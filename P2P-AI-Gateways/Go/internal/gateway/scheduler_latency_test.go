// scheduler_latency_test.go -- the scheduler ranks nodes by how soon they start answering (Outcome.StartSeconds),
// added 2026-11-15 after the PC load runs: nodes without instant pickup took about 1 s to pick a job up, the Go node
// about 10 ms, and the score did not see the difference. Security: start latencies derived from node-reported
// timings are bounded, so a node cannot claim an impossible start to rank first (CWE-20).
package gateway

import (
	"math"
	"testing"
)

func startOf(r *Registry, n *Node) float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return n.sched.StartS
}

// Two nodes alike in everything but how soon they start: the quicker one ranks first, deterministically.
func TestSchedulerPrefersTheNodeThatStartsSooner(t *testing.T) {
	r, _ := testRegistry(t)
	slow := addTestNode(t, r, &Node{Name: "a-slow", VRAMGB: 12})
	fast := addTestNode(t, r, &Node{Name: "b-fast", VRAMGB: 12})
	for _, c := range []struct {
		n *Node
		s float64
	}{{slow, 1.0}, {fast, 0.01}} {
		l, ok := r.Acquire(c.n, "m", 4)
		if !ok {
			t.Fatal("acquire")
		}
		r.Release(l, Outcome{Tokens: 50, GenSeconds: 1, StartSeconds: c.s})
	}
	for i := 0; i < 5; i++ { // the same state gives the same order every time
		eq(t, names(r.Candidates("m", 4, TrustPublic)), "b-fast,a-slow", "quicker start ranks first")
	}
	ex := r.Explain("m", 4, TrustPublic)
	cands := ex["candidates"].([]Map)
	lat := func(i int) float64 { return cands[i]["components"].(Map)["latency"].(float64) }
	if lat(0) != wLatency || math.Abs(lat(1)-wLatency*0.01/1.0) > 0.01 {
		t.Fatalf("latency components %v and %v", lat(0), lat(1))
	}
	if w := ex["weights"].(Map)["latency"]; w != wLatency {
		t.Fatalf("weights.latency = %v", w)
	}
}

// A node not measured yet gets the neutral half, so it is neither preferred nor starved.
func TestSchedulerUnmeasuredStartIsNeutral(t *testing.T) {
	r, _ := testRegistry(t)
	n := addTestNode(t, r, &Node{Name: "new", VRAMGB: 12})
	ex := r.Explain("m", 4, TrustPublic)
	c := ex["candidates"].([]Map)[0]
	if c["node"] != n.Name || c["components"].(Map)["latency"].(float64) != wLatency/2 {
		t.Fatalf("unmeasured latency component: %v", c)
	}
}

// For a whole (non-streamed) answer the start is the lease's wall time minus the reported generation time;
// impossible values are not recorded.
func TestSchedulerStartFromAWholeAnswer(t *testing.T) {
	r, now := testRegistry(t)
	n := addTestNode(t, r, &Node{Name: "n", VRAMGB: 12})
	l, _ := r.Acquire(n, "m", 4)
	*now += 1.25
	r.Release(l, Outcome{Tokens: 20, GenSeconds: 0.25})
	if s := startOf(r, n); math.Abs(s-1.0) > 1e-9 {
		t.Fatalf("start = %v, want 1.0", s)
	}
	// Generation longer than the whole lease (a node reporting nonsense): nothing recorded.
	l, _ = r.Acquire(n, "m", 4)
	*now += 0.1
	r.Release(l, Outcome{Tokens: 20, GenSeconds: 5})
	if s := startOf(r, n); math.Abs(s-1.0) > 1e-9 {
		t.Fatalf("start changed to %v by an impossible report", s)
	}
	// A start beyond maxStartSeconds is not recorded either.
	l, _ = r.Acquire(n, "m", 4)
	r.Release(l, Outcome{StartSeconds: maxStartSeconds + 1})
	if s := startOf(r, n); math.Abs(s-1.0) > 1e-9 {
		t.Fatalf("start changed to %v by an out-of-range value", s)
	}
	// Faults and busy refusals do not count as a start.
	l, _ = r.Acquire(n, "m", 4)
	r.Release(l, Outcome{Fault: true, StartSeconds: 0.001})
	l, _ = r.Acquire(n, "m", 4)
	r.Release(l, Outcome{Busy: true, StartSeconds: 0.001})
	if s := startOf(r, n); math.Abs(s-1.0) > 1e-9 {
		t.Fatalf("start changed to %v by a fault or a busy refusal", s)
	}
}

// measureStart records one job on n that started after s seconds.
func measureStart(t *testing.T, r *Registry, n *Node, s float64) {
	t.Helper()
	l, ok := r.Acquire(n, "m", 4)
	if !ok {
		t.Fatal("acquire")
	}
	r.Release(l, Outcome{Tokens: 50, GenSeconds: 1, StartSeconds: s})
}

// A node that was slow for a while (a degraded link) is tried again once its penalty has faded (startHalfLife),
// instead of staying last for good because it gets no work and so no new sample (link-delay chaos runs,
// 2026-11-15). If it is still slow, its next sample ranks it low again.
func TestSchedulerSlowStartFadesWithoutNewSamples(t *testing.T) {
	r, now := testRegistry(t)
	slow := addTestNode(t, r, &Node{Name: "a-slow", VRAMGB: 12})
	fast := addTestNode(t, r, &Node{Name: "b-fast", VRAMGB: 12})
	measureStart(t, r, slow, 3.0)
	measureStart(t, r, fast, 0.01)
	busyFast := func() string { // the fast node has one job in flight
		l, ok := r.Acquire(fast, "m", 4)
		if !ok {
			t.Fatal("acquire fast")
		}
		defer r.Release(l, Outcome{})
		return names(r.Candidates("m", 4, TrustPublic))
	}
	eq(t, busyFast(), "b-fast,a-slow", "right after a 3 s start the slow node ranks last even when the fast one is busy")
	*now += 120 // twelve half-lives without a sample from the slow node; both nodes keep heartbeating
	for _, n := range []*Node{slow, fast} {
		if err := r.Heartbeat(n, nil); err != nil {
			t.Fatal(err)
		}
	}
	eq(t, busyFast(), "a-slow,b-fast", "after the penalty faded the recovered node takes work when the fast one is busy")
	eq(t, names(r.Candidates("m", 4, TrustPublic)), "b-fast,a-slow", "both idle: the fast node still ranks first")
	ex := r.Explain("m", 4, TrustPublic)
	for _, c := range ex["candidates"].([]Map) {
		if c["node"] == "a-slow" {
			eff, _ := c["start_s_effective"].(float64)
			if raw, _ := c["start_s"].(float64); raw != 3.0 || eff >= 0.02 {
				t.Fatalf("explain start_s=%v start_s_effective=%v", c["start_s"], c["start_s_effective"])
			}
		}
	}
	measureStart(t, r, slow, 3.0) // still slow
	eq(t, busyFast(), "b-fast,a-slow", "a new slow sample ranks it low again")
}

func TestEffectiveStart(t *testing.T) {
	for _, c := range []struct{ s, at, min, now, want float64 }{
		{0, 0, 0.01, 100, 0},                 // not measured
		{0.01, 50, 0.01, 100, 0.01},          // already the quickest
		{2.01, 100, 0.01, 100, 2.01},         // no time passed
		{2.01, 100, 0.01, 110, 1.01},         // one half-life
		{2.01, 100, 0.01, 130, 0.01 + 2.0/8}, // three half-lives
		{2.01, 100, 0, 130, 2.01},            // no reference
	} {
		if got := effectiveStart(c.s, c.at, c.min, c.now); math.Abs(got-c.want) > 1e-9 {
			t.Fatalf("effectiveStart(%v, %v, %v, %v) = %v, want %v", c.s, c.at, c.min, c.now, got, c.want)
		}
	}
}
