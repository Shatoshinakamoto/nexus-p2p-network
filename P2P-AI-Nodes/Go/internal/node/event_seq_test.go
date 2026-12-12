package node

// event_seq_test.go -- numbered job events (event_seq_v1, PRC-B-01a; NODE-SPEC section 3.3): with a gateway that
// lists the feature, every event of a job carries seq 1, 2, ... and a token event is sent again after a 5xx (a gateway
// replica that stopped mid-job), with the same number, so the gateway can drop the copy. Without the feature the old
// behaviour stays: no number, and a token event is not sent again after a 5xx (an older gateway would count a copy
// twice and fail the job's result hash).

import (
	"reflect"
	"testing"
)

func TestEventSeqNumbersAndRetries(t *testing.T) {
	old := retrySleep
	retrySleep = func(float64) {}
	t.Cleanup(func() { retrySleep = old })
	gw, ol, n := setup(t)
	gw.Features = []string{"event_seq_v1"}
	ol.setLoaded("llama3.2:1b")
	cycle(t, n)
	gw.mu.Lock()
	gw.FailTokens = 1 // the first token event's answer is lost
	gw.mu.Unlock()
	gw.Send(cmd("r1", "run_inference", map[string]any{"job_id": "j1", "model_digest": d1, "prompt": "a b"}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return hasEvent(gw, "j1", "completed") })
	gw.mu.Lock()
	seqs := append([]any{}, gw.Seqs["j1"]...)
	gw.mu.Unlock()
	if len(seqs) < 3 {
		t.Fatalf("seqs = %v", seqs)
	}
	// The first event was sent twice with the same number; after that the numbers go up by one.
	if seqs[0] != float64(1) || seqs[1] != float64(1) {
		t.Fatalf("a retried event must keep its number: %v", seqs)
	}
	for i := 2; i < len(seqs); i++ {
		if seqs[i] != float64(i) {
			t.Fatalf("seqs = %v", seqs)
		}
	}
	n.mu.Lock()
	left := len(n.seqs)
	n.mu.Unlock()
	if left != 0 {
		t.Fatalf("a finished job's counter was kept (%d)", left)
	}
}

func TestEventSeqOffWithoutFeature(t *testing.T) {
	old := retrySleep
	retrySleep = func(float64) {}
	t.Cleanup(func() { retrySleep = old })
	gw, ol, n := setup(t)
	ol.setLoaded("llama3.2:1b")
	cycle(t, n)
	gw.mu.Lock()
	gw.FailTokens = 1
	gw.mu.Unlock()
	gw.Send(cmd("r1", "run_inference", map[string]any{"job_id": "j1", "model_digest": d1, "prompt": "a b"}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return hasEvent(gw, "j1", "completed") })
	gw.mu.Lock()
	seqs := append([]any{}, gw.Seqs["j1"]...)
	events := len(gw.Events["j1"])
	gw.mu.Unlock()
	want := make([]any, len(seqs))
	if !reflect.DeepEqual(seqs, want) {
		t.Fatalf("an older gateway got numbered events: %v", seqs)
	}
	// SECURITY/compat: the lost token event is not sent again (one attempt per event), as before.
	if len(seqs) != events+1 {
		t.Fatalf("%d attempts for %d stored events: a token event was retried without the feature", len(seqs), events)
	}
}
