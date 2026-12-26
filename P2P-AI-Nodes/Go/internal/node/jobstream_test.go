package node

import (
	"sync"
	"testing"
	"time"
)

func TestJobStreamSlowGatewayBatchesWithoutBlockingCallback(t *testing.T) {
	var mu sync.Mutex
	var events []map[string]any
	s := newJobStream(func(ev map[string]any) {
		time.Sleep(100 * time.Millisecond) // fake gateway with 100 ms RTT
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	defer s.close()

	start := time.Now()
	s.reasoning("thinking...")
	for range 32 {
		s.token("ab")
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("stream callback blocked on slow gateway: %v", elapsed)
	}

	ev := s.finish(jobStreamConfig{
		CompressResults:  true,
		CompressMinBytes: 8,
		ResultCopy:       ResultCopyOnRequest,
	}, map[string]any{})

	// Reasoning must never enter result_sha256 (hash of 32 x "ab" only).
	wantHash := SHA256Hex([]byte("abababababababababababababababababababababababababababababababab"))
	if ev["result_sha256"] != wantHash {
		t.Fatalf("result_sha256 = %v, want %v", ev["result_sha256"], wantHash)
	}
	if ev["tokens"] != 33 { // 1 reasoning + 32 tokens
		t.Fatalf("tokens = %v, want 33", ev["tokens"])
	}
	// ADR-048 A6: on_request omits copy unless gateway asks.
	if _, hasGzip := ev["result_gzip_b64"]; hasGzip {
		t.Fatal("unexpected result_gzip_b64 when result_copy was not requested")
	}
	mu.Lock()
	gotCount := len(events)
	mu.Unlock()
	if gotCount != ev["token_events"].(int) || gotCount >= 32 {
		t.Fatalf("expected coalesced batching (<32 events matching token_events), got events=%d token_events=%v", gotCount, ev["token_events"])
	}
}

func TestJobStreamResultCopyAndAbort(t *testing.T) {
	// A6 copy included when explicitly requested.
	s := newJobStream(func(ev map[string]any) {})
	defer s.close()
	s.token("hello world payload")
	ev := s.finish(jobStreamConfig{
		CompressResults:  true,
		CompressMinBytes: 8,
		ResultCopy:       ResultCopyOnRequest,
	}, map[string]any{"result_copy": true})
	if _, ok := ev["result_gzip_b64"].(string); !ok {
		t.Fatalf("expected result_gzip_b64 when requested, got %v", ev)
	}

	// A9 abort cancels ctx immediately and drops unsent tokens.
	var mu sync.Mutex
	sent := 0
	s2 := newJobStream(func(ev map[string]any) {
		time.Sleep(40 * time.Millisecond)
		mu.Lock()
		sent++
		mu.Unlock()
	})
	s2.token("first")
	for range 20 {
		s2.token("dropped")
	}
	s2.abort()
	select {
	case <-s2.ctx.Done():
	default:
		t.Fatal("expected abort to cancel job context")
	}
	mu.Lock()
	got := sent
	mu.Unlock()
	if got > 2 {
		t.Fatalf("expected abort to drop queued tokens, sent=%d", got)
	}
}
