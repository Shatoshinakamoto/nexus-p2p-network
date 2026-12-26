package node

// File: jobstream.go
// Purpose: ADR-051 R-4 / PRC-F-29 — single per-job stream owner encapsulating the ADR-048 changes:
//   - A9: per-job context.WithCancel so Cancel/Shutdown reaches backend prefill immediately;
//   - A1: single sender goroutine (jobSender) with adaptive batching so the stream callback never blocks on RTT;
//   - Integrity: answer builder, token count, reasoning exclusion, and result_sha256 / token_events proof;
//   - A6: optional compressed result copy only when the gateway requests it (or result_copy != "on_request").
//
// Inputs: tokens, reasoning chunks, tool calls, and optional terminal chunk metadata from the backend stream.
// Outputs: ordered token/reasoning/tool-call events and one terminal "completed" event map.
//
// Security notes:
//   - CWE-354 / NIST SI-7: reasoning text never enters the answer builder or result_sha256.
//   - CWE-400 / CWE-770: output tokens are bounded by the caller's limit; sender events are bounded by jobSender.
//   - Cancel: abort cancels ctx and drops queued tokens before returning.
// Dependencies: Go standard library, zcodec, existing jobSender and runtime_hints helpers.

import (
	"context"
	"encoding/base64"
	"strings"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/zcodec"
)

type jobStreamConfig struct {
	CompressResults  bool
	CompressMinBytes int
	CompressZstd     bool
	ResultCopy       string
}

type jobStream struct {
	ctx    context.Context
	cancel context.CancelFunc
	sender *jobSender
	text   strings.Builder
	tokens int
	final  map[string]any
	cut    bool // the node stopped reading at the output token limit, before the backend's final chunk
}

func newJobStream(send func(ev map[string]any)) *jobStream {
	ctx, cancel := context.WithCancel(context.Background())
	return &jobStream{
		ctx:    ctx,
		cancel: cancel,
		sender: newJobSender(send),
	}
}

func (s *jobStream) toolCalls(tc []any) { s.sender.toolCalls(tc) }

func (s *jobStream) reasoning(th string) {
	s.sender.reasoningText(th)
	s.tokens++
}

func (s *jobStream) token(tok string) {
	s.text.WriteString(tok)
	s.sender.token(tok)
	s.tokens++
}

func (s *jobStream) setDone(ch map[string]any) {
	if n := num(ch, "eval_count"); n > 0 {
		s.tokens = int(n)
	}
	s.final = ch
}

// abort stops the backend request and drops unsent queued tokens.
func (s *jobStream) abort() int {
	s.cancel()
	return s.sender.abort()
}

// close cancels the job context to release resources once the backend stream finishes.
func (s *jobStream) close() { s.cancel() }

// finish drains the sender and returns the completed event map (with optional A6 compressed result copy).
func (s *jobStream) finish(cfg jobStreamConfig, body map[string]any) map[string]any {
	sent := s.sender.finish()
	raw := []byte(s.text.String())
	// SECURITY: result_sha256 and token_events let the gateway prove the answer it received is the
	// whole answer; a token event lost on the way then fails the job instead of cutting the text (CWE-354, SI-7).
	ev := map[string]any{
		"type":          "completed",
		"tokens":        s.tokens,
		"result_sha256": SHA256Hex(raw),
		"token_events":  sent,
	}
	addBackendTimings(ev, s.final)
	if s.cut {
		ev["done_reason"] = "length"
	}
	// ADR-048 A6: with result_copy "on_request" the copy goes only to a gateway that asked for it (non-streamed jobs).
	if cfg.CompressResults && len(raw) >= cfg.CompressMinBytes && wantsResultCopy(cfg.ResultCopy, body) {
		if zcodec.Has(body["accept_compression"], zcodec.Zstd) && cfg.CompressZstd {
			if z, err := zcodec.Compress(zcodec.Zstd, raw); err == nil {
				ev["result_zstd_b64"] = base64.StdEncoding.EncodeToString(z)
			}
		}
		if _, done := ev["result_zstd_b64"]; !done {
			ev["result_gzip_b64"] = CompressB64(raw)
		}
	}
	return ev
}
