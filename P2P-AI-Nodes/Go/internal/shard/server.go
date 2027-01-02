package shard

// server.go -- the HTTP side of p2pshard: the gateway's signed /api/chat requests in, Ollama-style answers out.
//
// Purpose: accept a chat request only when the gateway signed it (HMAC-SHA256 over timestamp, nonce and the body
//   hash, the same scheme as gateway.SignRequest), turn it into ChatML turns and run one head stage for it.
// Inputs / trust boundaries: every request comes from the network. Nothing in it is used before the signature,
//   the timestamp window and the nonce check pass. The X-P2P-Plan header is passed through to p2p_stage_head,
//   which verifies the plan's Ed25519 signature itself.
// Outputs: an Ollama /api/chat answer (one JSON object, or NDJSON when stream is true). Errors carry short,
//   fixed messages only (CWE-209).
// Security controls: deny by default (NIST AC-3, IA-3); constant-time MAC compare (CWE-208); replay window and
//   bounded nonce cache (CWE-294, CWE-400); body size cap before reading (CWE-770); strict JSON with an
//   allow-list of roles and a refusal of tools, images and files the head cannot honour (CWE-20); one run at a time,
//   others 429 so the gateway tries another node (NIST SC-5); no prompt or plan in logs (CWE-532).
// Dependencies: Go standard library only.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
)

// Turn is one chat message for the head: role is system, user or assistant.
type Turn struct {
	Role    string
	Content string
}

// RunResult is one finished head run.
type RunResult struct {
	Text         string
	PromptTokens int // 0 when the head did not report it
	EvalTokens   int
}

// Runner runs one head stage. ErrBusy is never returned by a Runner (the server owns concurrency).
type Runner interface {
	Run(ctx context.Context, planB64 string, turns []Turn, maxNewTokens int) (*RunResult, error)
}

var (
	nonceRe = regexp.MustCompile(`^[0-9a-fA-F]{16,128}$`)
	sigRe   = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	b64Re   = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
)

// nonceCache remembers nonces seen inside the signature window. SECURITY: bounded (CWE-400); when full it refuses
// new requests rather than forgetting live nonces, so a flood cannot reopen a replay (fail closed, CWE-294).
type nonceCache struct {
	mu   sync.Mutex
	seen map[string]int64 // nonce (lower case) -> unix time it may be forgotten
	max  int
}

func newNonceCache(max int) *nonceCache { return &nonceCache{seen: map[string]int64{}, max: max} }

// use records nonce and reports whether it was fresh. now and until are unix seconds.
func (c *nonceCache) use(nonce string, now, until int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, dup := c.seen[nonce]; dup {
		return false
	}
	if len(c.seen) >= c.max {
		for k, exp := range c.seen {
			if exp < now {
				delete(c.seen, k)
			}
		}
		if len(c.seen) >= c.max {
			return false
		}
	}
	c.seen[nonce] = until
	return true
}

// Server answers the gateway. Create it with NewServer.
type Server struct {
	cfg     *Config
	key     []byte
	run     Runner
	log     *slog.Logger
	now     func() time.Time
	slot    chan struct{} // capacity 1: one head run at a time
	waiting atomic.Int32  // requests waiting for the slot
	nonces  *nonceCache

	// Lend is the computer's own limits file (DSV-72); nil allows everything. Set it before the first request.
	Lend *lendlimits.Guard
}

// NewServer builds the handler state. key is GATEWAY_SIGNING_KEY's value (from cfg.SigningKeyFile).
func NewServer(cfg *Config, key []byte, run Runner, log *slog.Logger) *Server {
	return &Server{cfg: cfg, key: key, run: run, log: log, now: time.Now, slot: make(chan struct{}, 1),
		nonces: newNonceCache(100000)}
}

// lending says why the limits file stops new answers now, or "". Work of the person's own gateways is not lending: the
// head only runs plans signed by one of head.trusted_gateways, so when all of those are the person's own, so is the work.
// SECURITY: the ids come from this program's own settings, never from the request (CWE-290).
func (s *Server) lending() string {
	own := len(s.cfg.Head.TrustedGateways) > 0
	for _, g := range s.cfg.Head.TrustedGateways {
		own = own && s.Lend.Own(g)
	}
	if own {
		return ""
	}
	return s.Lend.Refuse(lendlimits.Compute)
}

type apiError struct {
	status int
	msg    string
}

func fail(status int, msg string) *apiError { return &apiError{status, msg} }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ServeHTTP routes: GET /healthz (no secrets, no model details) and POST /api/chat. Everything else is 404.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/healthz" && r.Method == http.MethodGet:
		writeJSON(w, 200, map[string]any{"ok": true})
	case r.URL.Path == "/api/chat" && r.Method == http.MethodPost:
		if e := s.chat(w, r); e != nil {
			if e.status == http.StatusTooManyRequests {
				w.Header().Set("Retry-After", "1")
			}
			writeJSON(w, e.status, map[string]any{"error": e.msg})
		}
	default:
		writeJSON(w, 404, map[string]any{"error": "not found"})
	}
}

// verify checks the gateway's signature over raw. SECURITY: deny by default; constant-time compare (CWE-208);
// timestamp window (CWE-294); the nonce is only recorded after the MAC matched, so unsigned noise cannot fill the
// cache (CWE-400).
func (s *Server) verify(r *http.Request, raw []byte) *apiError {
	ts, nonce, sig := r.Header.Get("X-P2P-Timestamp"), r.Header.Get("X-P2P-Nonce"), r.Header.Get("X-P2P-Signature")
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || len(ts) > 20 || !nonceRe.MatchString(nonce) || !sigRe.MatchString(sig) {
		return fail(401, "missing or malformed gateway signature")
	}
	now := s.now().Unix()
	if t < now-SignatureWindowS || t > now+SignatureWindowS {
		return fail(401, "gateway signature outside the accepted time window")
	}
	sum := sha256.Sum256(raw)
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(ts + "." + nonce + "." + hex.EncodeToString(sum[:])))
	want := mac.Sum(nil)
	got, _ := hex.DecodeString(sig)
	if !hmac.Equal(want, got) {
		return fail(401, "bad gateway signature")
	}
	// SECURITY: key on the lower-cased nonce, so a case change of the same hex is still a replay (CWE-294).
	if !s.nonces.use(string(bytes.ToLower([]byte(nonce))), now, t+SignatureWindowS+1) {
		return fail(401, "replayed request")
	}
	return nil
}

// chatRequest is the part of the gateway's Ollama body p2pshard reads. Other keys (workspace_id, options other
// than num_predict) are accepted and ignored; tools, format, files and images are refused below.
type chatRequest struct {
	Model    string            `json:"model"`
	Messages []json.RawMessage `json:"messages"`
	Stream   bool              `json:"stream"`
	Options  map[string]any    `json:"options"`
	Tools    []json.RawMessage `json:"tools"`
	Format   json.RawMessage   `json:"format"`
	Files    json.RawMessage   `json:"files"`
}

// parseTurns validates the messages. SECURITY: allow-listed roles; string content only; tool calls and images
// refused, since the head would silently drop them (CWE-20); count and total size bounded (CWE-770).
func parseTurns(msgs []json.RawMessage) ([]Turn, *apiError) {
	if len(msgs) == 0 || len(msgs) > MaxTurns {
		return nil, fail(400, "messages must hold 1-512 turns")
	}
	out := make([]Turn, 0, len(msgs))
	total := 0
	for _, m := range msgs {
		var t struct {
			Role      string          `json:"role"`
			Content   *string         `json:"content"`
			Images    json.RawMessage `json:"images"`
			ToolCalls json.RawMessage `json:"tool_calls"`
		}
		if json.Unmarshal(m, &t) != nil {
			return nil, fail(400, "each message must be {role, content} with string content")
		}
		switch t.Role {
		case "system", "user", "assistant":
		default:
			return nil, fail(400, "split models accept only system, user and assistant turns")
		}
		if !isNull(t.Images) || !isNull(t.ToolCalls) {
			return nil, fail(400, "split models do not take images or tool calls")
		}
		c := ""
		if t.Content != nil {
			c = *t.Content
		}
		total += len(c) + 32
		if total > MaxPromptBytes/2 { // base64 in the prompt file grows it by 4/3
			return nil, fail(413, "the conversation is too long for this model")
		}
		out = append(out, Turn{Role: t.Role, Content: c})
	}
	return out, nil
}

func isNull(r json.RawMessage) bool {
	s := string(bytes.TrimSpace(r))
	return s == "" || s == "null" || s == "[]"
}

// maxTokens picks the run's token budget: options.num_predict when it is a positive number below the configured
// cap, else the cap. SECURITY: the client can only lower the operator's bound (CWE-770).
func (s *Server) maxTokens(opts map[string]any) int {
	n := s.cfg.MaxNewTokens
	if v, ok := opts["num_predict"].(float64); ok && v >= 1 && v < float64(n) {
		n = int(v)
	}
	return n
}

// takeSlot reserves the one head for a request, waiting up to queue_wait_s; false = busy or the caller went away.
func (s *Server) takeSlot(ctx context.Context) bool {
	select {
	case s.slot <- struct{}{}:
		return true
	default:
	}
	if s.waiting.Add(1) > MaxWaiting || *s.cfg.QueueWaitS == 0 {
		s.waiting.Add(-1)
		return false
	}
	defer s.waiting.Add(-1)
	t := time.NewTimer(time.Duration(*s.cfg.QueueWaitS) * time.Second)
	defer t.Stop()
	select {
	case s.slot <- struct{}{}:
		return true
	case <-t.C:
	case <-ctx.Done():
	}
	return false
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request) *apiError {
	// SECURITY: bounded read before anything else (CWE-770); a gzip body is refused (p2pshard never registers
	// accepts_gzip), so no decompression bomb path exists (CWE-409).
	if r.Header.Get("Content-Encoding") != "" {
		return fail(415, "compressed bodies are not accepted")
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
	if err != nil {
		return fail(400, "cannot read the body")
	}
	if len(raw) > MaxBodyBytes {
		return fail(413, "body too large")
	}
	if e := s.verify(r, raw); e != nil {
		s.log.Warn("request refused", "reason", e.msg, "remote", r.RemoteAddr)
		return e
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var req chatRequest
	if dec.Decode(&req) != nil {
		return fail(400, "body must be an Ollama chat request")
	}
	if req.Model != s.cfg.Model.Name {
		return fail(404, "this node does not serve that model")
	}
	if len(req.Tools) > 0 || !isNull(req.Format) || !isNull(req.Files) {
		return fail(400, "split models do not take tools, formats or files")
	}
	turns, e := parseTurns(req.Messages)
	if e != nil {
		return e
	}
	plan := r.Header.Get("X-P2P-Plan")
	// SECURITY: shape and size only; p2p_stage_head verifies the signature, lifetime, digest and stage (CWE-345).
	if plan == "" || len(plan) > MaxPlanB64Bytes || !b64Re.MatchString(plan) {
		return fail(400, "a gateway-signed execution plan is required")
	}
	if _, err := base64.StdEncoding.DecodeString(plan); err != nil {
		return fail(400, "a gateway-signed execution plan is required")
	}
	// The person's own limits come before the slot: 429 sends the gateway to another node (DSV-72).
	if why := s.lending(); why != "" {
		s.log.Info("request refused by the limits file", "reason", why)
		return fail(http.StatusTooManyRequests, "busy")
	}
	// SECURITY: one run at a time; a few requests wait a bounded time, the rest get 429 and the gateway tries another
	// node (NIST SC-5, CWE-770). Go serves channel senders in arrival order, so nobody is overtaken.
	if !s.takeSlot(r.Context()) {
		return fail(http.StatusTooManyRequests, "busy")
	}
	defer func() { <-s.slot }()

	jobID := r.Header.Get("X-P2P-Job-Id")
	if !gwIDRe.MatchString(jobID) {
		jobID = "" // CWE-117: only an id-shaped value is logged
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(s.cfg.RunTimeoutS)*time.Second)
	defer cancel()
	start := s.now()
	res, err := s.run.Run(ctx, plan, turns, s.maxTokens(req.Options))
	if err != nil {
		var re *RunError
		code := -1
		if errors.As(err, &re) {
			code = re.ExitCode
		}
		s.log.Error("head run failed", "job_id", jobID, "exit_code", code, "detail", errText(err))
		return fail(502, "the split model could not answer")
	}
	s.log.Info("head run done", "job_id", jobID, "turns", len(turns), "seconds", s.now().Sub(start).Seconds(),
		"eval_tokens", res.EvalTokens)
	msg := map[string]any{"role": "assistant", "content": res.Text}
	final := map[string]any{"model": s.cfg.Model.Name, "created_at": s.now().UTC().Format(time.RFC3339Nano),
		"message": msg, "done": true, "done_reason": "stop", "prompt_eval_count": res.PromptTokens,
		"eval_count": res.EvalTokens, "total_duration": s.now().Sub(start).Nanoseconds()}
	if !req.Stream {
		writeJSON(w, 200, final)
		return nil
	}
	// Streaming: the head prints the answer at the end of its run, so it goes out as one chunk, then the done line.
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	enc := json.NewEncoder(w)
	_ = enc.Encode(map[string]any{"model": s.cfg.Model.Name, "created_at": final["created_at"], "message": msg, "done": false})
	final["message"] = map[string]any{"role": "assistant", "content": ""}
	_ = enc.Encode(final)
	return nil
}

func errText(err error) string {
	s := err.Error()
	if len(s) > 512 {
		s = s[:512]
	}
	return s
}
