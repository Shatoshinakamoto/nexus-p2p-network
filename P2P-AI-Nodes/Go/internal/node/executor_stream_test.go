package node

// executor_stream_test.go — ADR-048 A1 (Pass 9): token events of a job are sent by one sender per job that batches
// whatever accumulated while the previous POST was in flight, so a slow round trip no longer caps the job's token
// rate at 8 tokens per round trip (docs/brainstorm/09 §1, docs/brainstorm/13 §1).
//
// The tests drive the Executor directly with a mock Ollama that streams at a fixed rate and an emit function that
// takes a fixed time per call, like the synchronous authenticated POST of node.postEvent.
// Security properties exercised: events of one job are never sent concurrently or out of order; result_sha256 and
// token_events still prove completeness (CWE-354); a token batch is bounded in size (CWE-770); a cancelled job sends
// no further token events.

import (
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// recorder is an emit function that takes rtt per call (token events only) and records every event in order. It
// fails the test if two calls overlap: the executor must never send two events of one job at once.
type recorder struct {
	t      *testing.T
	rtt    time.Duration
	mu     sync.Mutex
	events []map[string]any
	busy   atomic.Int32
	// hold, when set, keeps the first token event "in flight" until it is closed (or 30 s, so a fault cannot hang).
	hold <-chan struct{}
	held bool
}

func (r *recorder) emit(_ string, ev map[string]any) {
	if r.busy.Add(1) != 1 {
		r.t.Errorf("two events of one job were sent at the same time")
	}
	if ev["type"] == "token" {
		time.Sleep(r.rtt)
		if r.hold != nil && !r.held { // held is safe: overlapping calls already fail the test above
			r.held = true
			select {
			case <-r.hold:
			case <-time.After(30 * time.Second):
				r.t.Error("the backend stream did not end while the first token event was in flight")
			}
		}
	}
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
	r.busy.Add(-1)
}

func (r *recorder) snapshot() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]map[string]any(nil), r.events...)
}

// streamJob runs one generate job of words tokens at chunkDelay per token through an executor whose events take rtt
// each, and returns the recorder and the wall time.
func streamJob(t *testing.T, words int, chunkDelay, rtt time.Duration) (*recorder, time.Duration) {
	t.Helper()
	m := NewMockOllama(map[string]string{"m:1": "sha256:" + strings.Repeat("a", 64)})
	t.Cleanup(m.Close)
	m.ChunkDelay = chunkDelay
	o, err := NewOllamaWithPolicy(m.URL, TLSConfig{}, false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Defaults()
	cfg.MaxOutputTokens = words + 16
	rec := &recorder{t: t, rtt: rtt}
	e := NewExecutor(cfg, o, rec.emit, MainUpstream)
	if c := e.Admit("j"); c != "" {
		t.Fatalf("admit: %s", c)
	}
	prompt := strings.TrimSpace(strings.Repeat("w ", words)) // the mock echoes "echo:" + prompt, one token per word
	start := time.Now()
	e.Run("j", "m:1", map[string]any{"prompt": prompt})
	return rec, time.Since(start)
}

// checkComplete verifies that the token events add up to the answer the completed event describes.
func checkComplete(t *testing.T, evs []map[string]any) (text string, tokenEvents int) {
	t.Helper()
	var sb strings.Builder
	for _, ev := range evs {
		if ev["type"] == "token" {
			sb.WriteString(ev["token"].(string))
			tokenEvents++
		}
	}
	last := evs[len(evs)-1]
	if last["type"] != "completed" {
		t.Fatalf("last event %v", last)
	}
	if last["result_sha256"] != SHA256Hex([]byte(sb.String())) {
		t.Fatal("result_sha256 does not match the streamed text")
	}
	if got := last["token_events"]; got != tokenEvents {
		t.Fatalf("token_events %v, sent %d", got, tokenEvents)
	}
	return sb.String(), tokenEvents
}

// TestStreamRateNotCappedByRoundTrip is the A1 guard. Before A1 a job could send at most 8 tokens per round trip;
// with one batching sender per job, whatever arrives while an event is in flight goes out together in the next one.
// It counts events instead of timing them, so it does not depend on the machine's speed: the first token event is
// kept in flight until the backend has written all 200 tokens. Capped at 8 tokens per round trip, the job would need
// at least 25 events; batching needs a handful.
func TestStreamRateNotCappedByRoundTrip(t *testing.T) {
	const words = 200
	m := NewMockOllama(map[string]string{"m:1": "sha256:" + strings.Repeat("a", 64)})
	t.Cleanup(m.Close)
	m.ChunkDelay = time.Millisecond // any delay selects the mock's chunk-by-chunk stream
	release := make(chan struct{})
	m.StreamDone = func() {
		// The pause lets the node read what is still in the loopback buffer; it is not a speed limit.
		time.AfterFunc(500*time.Millisecond, func() { close(release) })
	}
	o, err := NewOllamaWithPolicy(m.URL, TLSConfig{}, false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Defaults()
	cfg.MaxOutputTokens = words + 16
	rec := &recorder{t: t, hold: release}
	e := NewExecutor(cfg, o, rec.emit, MainUpstream)
	if c := e.Admit("j"); c != "" {
		t.Fatalf("admit: %s", c)
	}
	e.Run("j", "m:1", map[string]any{"prompt": strings.TrimSpace(strings.Repeat("w ", words))})
	text, n := checkComplete(t, rec.snapshot())
	if !strings.HasPrefix(text, "echo:w ") || strings.Count(text, " ") != words {
		t.Fatalf("streamed text has %d tokens: %.40q", strings.Count(text, " "), text)
	}
	t.Logf("A1: %d tokens in %d token events", words, n)
	if n > words/8/2 {
		t.Fatalf("%d token events for %d tokens; the stream is still capped by the round trip", n, words)
	}
}

// TestStreamFirstTokenIsNotHeldBack: the first token goes out as soon as it exists (time to first token), not after
// a batch fills.
func TestStreamFirstTokenIsNotHeldBack(t *testing.T) {
	rec, _ := streamJob(t, 40, 10*time.Millisecond, 0)
	evs := rec.snapshot()
	var first map[string]any
	for _, ev := range evs {
		if ev["type"] == "token" {
			first = ev
			break
		}
	}
	if first == nil || first["token"] != "echo:w " {
		t.Fatalf("first token event %v, want exactly the first token", first)
	}
	checkComplete(t, evs)
}

// TestStreamBatchesAreBounded: a fast model behind a very slow round trip still sends bounded token events
// (maxBatchTokens), and every token arrives in order.
func TestStreamBatchesAreBounded(t *testing.T) {
	words := maxBatchTokens*3 + 7
	rec, _ := streamJob(t, words, 0, 30*time.Millisecond)
	evs := rec.snapshot()
	text, _ := checkComplete(t, evs)
	if strings.Count(text, " ") != words {
		t.Fatalf("%d tokens arrived, want %d", strings.Count(text, " "), words)
	}
	for _, ev := range evs {
		if s, _ := ev["token"].(string); strings.Count(s, " ") > maxBatchTokens || len(s) > maxBatchBytes {
			t.Fatalf("token event of %d tokens / %d bytes exceeds the batch bound", strings.Count(s, " "), len(s))
		}
	}
}

// TestStreamLocalGatewayStillBatches: with a near-zero round trip the sender must not send one POST per token
// forever; it coalesces for at most batchLinger, so a fast local stream of 300 tokens takes far fewer events.
func TestStreamLocalGatewayStillBatches(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test")
	}
	rec, _ := streamJob(t, 300, 500*time.Microsecond, 0)
	_, n := checkComplete(t, rec.snapshot())
	if n > 300/4 {
		t.Fatalf("%d token events for 300 tokens; local streams should still be batched", n)
	}
	t.Logf("local: 300 tokens in %d token events", n)
}

// TestStreamCancelStopsTokenEvents: after cancel_job no further token events are sent and the job ends with the
// cancelled error, after every earlier event.
func TestStreamCancelStopsTokenEvents(t *testing.T) {
	m := NewMockOllama(map[string]string{"m:1": "sha256:" + strings.Repeat("a", 64)})
	t.Cleanup(m.Close)
	m.ChunkDelay = 5 * time.Millisecond
	o, err := NewOllamaWithPolicy(m.URL, TLSConfig{}, false)
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{t: t, rtt: 20 * time.Millisecond}
	e := NewExecutor(Defaults(), o, rec.emit, MainUpstream)
	if c := e.Admit("j"); c != "" {
		t.Fatal(c)
	}
	go func() { time.Sleep(150 * time.Millisecond); e.Cancel("j") }()
	e.Run("j", "m:1", map[string]any{"prompt": strings.TrimSpace(strings.Repeat("w ", 400))})
	evs := rec.snapshot()
	last := evs[len(evs)-1]
	if last["type"] != "error" || last["error"].(map[string]any)["code"] != "cancelled" {
		t.Fatalf("last event %v, want the cancelled error", last)
	}
	tokens := 0
	for _, ev := range evs {
		if ev["type"] == "token" {
			tokens += strings.Count(ev["token"].(string), " ")
		}
	}
	if tokens >= 400 {
		t.Fatalf("all %d tokens were sent despite the cancel", tokens)
	}
}

// TestCancelReachesPrefill (ADR-048 A9): a job cancelled while the backend is still evaluating a long prompt (no
// chunk yet) ends at once and closes the backend request, instead of holding the slot until the first chunk.
func TestCancelReachesPrefill(t *testing.T) {
	m := NewMockOllama(map[string]string{"m:1": "sha256:" + strings.Repeat("a", 64)})
	t.Cleanup(m.Close)
	m.Hang = 30 * time.Second // a 30 s prefill
	o, err := NewOllamaWithPolicy(m.URL, TLSConfig{}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, stop := range []string{"cancelled", "unavailable"} {
		rec := &recorder{t: t}
		e := NewExecutor(Defaults(), o, rec.emit, MainUpstream)
		if c := e.Admit("j"); c != "" {
			t.Fatal(c)
		}
		go func() {
			time.Sleep(100 * time.Millisecond)
			if stop == "cancelled" {
				e.Cancel("j")
			} else {
				e.Shutdown()
			}
		}()
		start := time.Now()
		e.Run("j", "m:1", map[string]any{"prompt": "w"})
		if took := time.Since(start); took > 2*time.Second {
			t.Fatalf("%s: Run returned after %v; the stop did not reach the backend", stop, took)
		}
		evs := rec.snapshot()
		last := evs[len(evs)-1]
		if last["type"] != "error" || last["error"].(map[string]any)["code"] != stop {
			t.Fatalf("%s: last event %v", stop, last)
		}
		if e.ActiveJobs() != 0 {
			t.Fatalf("%s: slot not released", stop)
		}
	}
}

// encodedLen is an upper bound on the JSON-encoded size for any bytes, and exact for plain ASCII (ADR-055).
func TestEncodedLenBoundsJSON(t *testing.T) {
	cases := []string{"", "hello world", `"quoted" \back\`, "<a href=x>&amp;</a>", "\x00\x01\n\t\x7f", "héllo 世界 🙂",
		"\xff\xfe broken utf8 \xc3", "\u2028\u2029"}
	for i := 0; i < 256; i++ {
		cases = append(cases, string([]byte{byte(i), byte(255 - i), 'a'}))
	}
	for _, s := range cases {
		b, _ := json.Marshal(s)
		if got, real := encodedLen(s), len(b)-2; got < real {
			t.Fatalf("encodedLen(%q) = %d < %d", s, got, real)
		}
	}
	if encodedLen("plain text 123") != len("plain text 123") {
		t.Fatal("not exact for printable ASCII")
	}
}

// Escape-heavy tokens still give token events whose encoded body stays under maxBatchBytes (+ quotes).
func TestBatchBoundCountsEncodedBytes(t *testing.T) {
	s := &jobSender{closed: true}
	for i := 0; i < 2000; i++ {
		s.queue = append(s.queue, streamItem{text: strings.Repeat("<\x01>&\"\\", 8)}) // 48 bytes, 224 encoded
		s.queuedTok++
	}
	evs, _ := s.takeLocked(time.Now())
	total := 0
	for _, ev := range evs {
		b, _ := json.Marshal(ev["token"])
		if len(b)-2 > maxBatchBytes {
			t.Fatalf("encoded token event %d bytes > %d", len(b)-2, maxBatchBytes)
		}
		total += len(ev["token"].(string))
	}
	if total != 2000*48 || len(evs) < 2 {
		t.Fatalf("tokens lost or not split: %d bytes in %d events", total, len(evs))
	}
}
