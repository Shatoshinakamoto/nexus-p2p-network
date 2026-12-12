// job_failover_test.go tests failover of a running job (job_failover.go, PRC-E-26 / PRC-F-06) with attached fake
// nodes: a node dies while it runs a job and the job is re-run once on another node (non-streamed), a stream that
// already sent text ends with job_moved_restart_required, the move cap and the off switch, the trust and digest
// rules for the target, and the config keys.
//
// SECURITY: the hostile cases are a move to a lower trust level (CWE-284), a move to a node holding another model
// digest (CWE-494), unbounded moves (CWE-400), and a cut-off stream that looks complete (CWE-754).
package gateway

import (
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// failEnv is a gateway with failover on and two attached nodes that both serve model "m". The first node that
// receives a job sends one partial token and then dies (stops heartbeating); the other answers "from-survivor".
type failEnv struct {
	*attachEnv
	a, b  *fakeNode
	died  atomic.Pointer[fakeNode]
	runsA atomic.Int32
	runsB atomic.Int32
}

func newFailEnv(t *testing.T, mod func(*Config)) *failEnv {
	t.Helper()
	ae := setupAttach(t, func(c *Config) {
		c.HeartbeatTimeoutSec = 1
		c.NodeTimeoutSec = 10
		c.JobFailover = true
		if mod != nil {
			mod(c)
		}
	})
	fe := &failEnv{attachEnv: ae}
	fe.a, fe.b = newFakeNode(t, ae), newFakeNode(t, ae)
	for _, f := range []*fakeNode{fe.a, fe.b} {
		f := f
		f.attach(enroll)
		f.onRun = func(Map) []Map {
			if fe.died.CompareAndSwap(nil, f) {
				go func() { time.Sleep(30 * time.Millisecond); f.shutdown() }() // dies mid-job: no more heartbeats
				return []Map{{"type": "token", "token": "PARTIAL-FROM-DEAD-NODE"}}
			}
			return []Map{{"type": "token", "token": "from-survivor"}, {"type": "completed", "tokens": 1}}
		}
		f.run()
		t.Cleanup(f.shutdown)
	}
	return fe
}

func (fe *failEnv) moves() map[string]uint64 {
	m := fe.gw.metrics
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]uint64{}
	for k, v := range m.jobMoves {
		out[k] = v
	}
	return out
}

func (fe *failEnv) survivor() *fakeNode {
	if fe.died.Load() == fe.a {
		return fe.b
	}
	return fe.a
}

// A non-streamed job whose node dies mid-job is re-run from scratch on the other node: the caller gets exactly the
// survivor's answer, none of the dead node's partial text, and the move is counted.
func TestJobFailoverNonStreamedRerun(t *testing.T) {
	fe := newFailEnv(t, nil)
	k := fe.userKey(-1)
	r := fe.call("POST", "/api/chat", k, chat("hi", Map{"stream": false}))
	eq(t, r.status, 200, r.text)
	eq(t, r.json["message"].(Map)["content"], "from-survivor", "answer comes from the surviving node only")
	if strings.Contains(r.text, "PARTIAL") {
		t.Fatalf("the dead node's partial output leaked: %s", r.text)
	}
	if fe.died.Load() == nil {
		t.Fatal("no node died")
	}
	fe.survivor().mu.Lock()
	n := len(fe.survivor().runs)
	fe.survivor().mu.Unlock()
	eq(t, n, 1, "the survivor ran the job once")
	eq(t, fe.moves()["moved"], uint64(1), "moved counter")
}

// With MAX_MOVES=0 a lost job is not moved: a retryable 503 with the exhausted code, never a second run.
func TestJobFailoverMoveCap(t *testing.T) {
	fe := newFailEnv(t, func(c *Config) { c.JobFailoverMaxMoves = 0 })
	r := fe.call("POST", "/api/chat", fe.userKey(-1), chat("hi", Map{"stream": false}))
	eq(t, r.status, 503, r.text)
	if !strings.Contains(r.text, "could not be moved") || r.h.Get("Retry-After") == "" {
		t.Fatalf("want the retryable job-not-moved answer: %s", r.text)
	}
	eq(t, fe.moves()["exhausted"], uint64(1), "exhausted counter")
	s := fe.survivor()
	s.mu.Lock()
	defer s.mu.Unlock()
	eq(t, len(s.runs), 0, "the other node never ran the job")
}

// A stream that already sent text is NOT moved or resumed: it ends with the stable restart code, and the
// survivor's text never appears in it (no duplicated or mixed output).
func TestJobFailoverStreamRestartRequired(t *testing.T) {
	fe := newFailEnv(t, nil)
	r := fe.call("POST", "/api/chat", fe.userKey(-1), chat("hi", nil))
	if !strings.Contains(r.text, "PARTIAL-FROM-DEAD-NODE") {
		t.Fatalf("the first text should have been streamed: %s", r.text)
	}
	if strings.Contains(r.text, "from-survivor") {
		t.Fatalf("stream mixed in a second node's output: %s", r.text)
	}
	lines := strings.Split(strings.TrimSpace(r.text), "\n")
	var last Map
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil {
		t.Fatalf("last line %q", lines[len(lines)-1])
	}
	eq(t, last["code"], jobMovedRestartCode, "stable error code on the last line")
	if last["done"] == true {
		t.Fatal("a cut-off stream must not end as done")
	}
	eq(t, fe.moves()["restart_required"], uint64(1), "restart_required counter")
	s := fe.survivor()
	s.mu.Lock()
	defer s.mu.Unlock()
	eq(t, len(s.runs), 0, "the survivor never ran the job")
}

// The SSE form carries the code in error.type.
func TestJobFailoverStreamRestartRequiredSSE(t *testing.T) {
	fe := newFailEnv(t, nil)
	r := fe.call("POST", "/v1/chat/completions", fe.userKey(-1), chat("hi", Map{"stream": true}))
	if !strings.Contains(r.text, `"type":"`+jobMovedRestartCode+`"`) || strings.Contains(r.text, "from-survivor") {
		t.Fatalf("SSE stream: %s", r.text)
	}
}

// With failover off (the default) nothing is counted and the job record has no moves; the config default is off.
func TestJobFailoverOffByDefault(t *testing.T) {
	if DefaultConfig().JobFailover {
		t.Fatal("GATEWAY_JOB_FAILOVER must default to off")
	}
	fe := newFailEnv(t, func(c *Config) { c.JobFailover = false })
	_ = fe.call("POST", "/v1/chat/completions", fe.userKey(-1), chat("hi", Map{"stream": true}))
	eq(t, len(fe.moves()), 0, "no job-move metrics with failover off")
}

// A stalled stream (alive, no events) is lost after the stall deadline.
func TestJobFailoverStall(t *testing.T) {
	ae := setupAttach(t, func(c *Config) {
		c.NodeTimeoutSec = 20
		c.JobFailover = true
		c.JobFailoverStallSec = 1
	})
	stuck, ok := newFakeNode(t, ae), newFakeNode(t, ae)
	var first atomic.Pointer[fakeNode]
	for _, f := range []*fakeNode{stuck, ok} {
		f := f
		f.attach(enroll)
		f.onRun = func(Map) []Map {
			if first.CompareAndSwap(nil, f) {
				return nil // acknowledges the job, heartbeats on, sends nothing
			}
			return []Map{{"type": "token", "token": "unstuck"}, {"type": "completed", "tokens": 1}}
		}
		f.run()
		t.Cleanup(f.shutdown)
	}
	r := ae.call("POST", "/api/chat", ae.userKey(-1), chat("hi", Map{"stream": false}))
	eq(t, r.status, 200, r.text)
	eq(t, r.json["message"].(Map)["content"], "unstuck", "the stalled job moved to the other node")
}

// SECURITY: a move never goes to a lower trust level (CWE-284) nor to another model digest (CWE-494).
func TestJobMoverEligibility(t *testing.T) {
	fe := newFailEnv(t, nil)
	nodes := attachedNodes(fe.gw)
	if len(nodes) != 2 {
		t.Fatalf("nodes: %d", len(nodes))
	}
	hi, lo := nodes[0], nodes[1]
	hi.SetTrust(TrustPrivate)
	lo.SetTrust(TrustTrusted)
	mv := fe.gw.newJobMover(&job{ID: "j"}, "m")
	mv.begin(hi)
	if !mv.eligible(lo) { // no move granted yet: the plan decides, eligible only filters moves
		t.Fatal("before a move every planned node is eligible")
	}
	if !mv.lose() {
		t.Fatal("first move must be granted")
	}
	if mv.eligible(lo) {
		t.Fatal("a move to a lower trust level must be refused")
	}
	hi.SetTrust(TrustTrusted)
	mv.begin(hi) // the job now runs on a node of the same level as lo
	if !mv.eligible(lo) {
		t.Fatal("the same trust level is allowed")
	}
	// another digest on the target
	fe.gw.attach.mu.Lock()
	for _, p := range fe.gw.attach.peers {
		if p.peerID == lo.attachPeer {
			p.loaded["m"] = strings.Repeat("b", 64)
		}
	}
	fe.gw.attach.mu.Unlock()
	if mv.eligible(lo) {
		t.Fatal("a move to a node with another model digest must be refused")
	}
	if mv.lose() { // cap of 1 reached
		t.Fatal("second move must be refused at the default cap of 1")
	}
	m := fe.moves()
	if m["skipped_trust"] != 1 || m["skipped_digest"] != 1 || m["exhausted"] != 1 || m["moved"] != 1 {
		t.Fatalf("metrics: %v", m)
	}
	if fe.gw.metrics == nil || (&job{Moves: 1}).pub()["moves"] != 1 {
		t.Fatal("the job record shows the move count")
	}
}

func TestJobFailoverConfig(t *testing.T) {
	get := func(kv map[string]string) func(string) string {
		return func(k string) string {
			switch k {
			case "GATEWAY_ADMIN_KEY":
				return adminKey
			case "GATEWAY_ENROLL_TOKEN":
				return enroll
			case "GATEWAY_SIGNING_KEY":
				return signKey
			}
			return kv[k]
		}
	}
	for _, tc := range []struct {
		env map[string]string
		ok  bool
	}{
		{map[string]string{}, true},
		{map[string]string{"GATEWAY_JOB_FAILOVER": "on", "GATEWAY_JOB_FAILOVER_MAX_MOVES": "2", "GATEWAY_JOB_FAILOVER_STALL_SEC": "30"}, true},
		{map[string]string{"GATEWAY_JOB_FAILOVER": "maybe"}, false},
		{map[string]string{"GATEWAY_JOB_FAILOVER_MAX_MOVES": "3"}, false},
		{map[string]string{"GATEWAY_JOB_FAILOVER_MAX_MOVES": "-1"}, false},
		{map[string]string{"GATEWAY_JOB_FAILOVER_STALL_SEC": "0.5"}, false},
		{map[string]string{"GATEWAY_JOB_FAILOVER_STALL_SEC": "5000"}, false},
	} {
		c, err := ConfigFromEnv(get(tc.env))
		if err == nil {
			err = c.Validate()
		}
		if (err == nil) != tc.ok {
			t.Errorf("%v: err = %v, want ok=%v", tc.env, err, tc.ok)
		}
	}
}
