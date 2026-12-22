// embodied_hands_e2e_test.go — end-to-end test of remote hands: the real gateway relay (embodied_hands.go) and the
// provider helper P2P-AI-Nodes/Go/embodiedhands with a fake executor (EMB-43, ENW-6, ENW-12, EMB-47).
//
// Covers: a task admitted by the owner's policy runs, every step passes the gate, and the requester sees "done" with
// the receipt digest and step count; a capability the owner did not switch on is refused at the provider even
// though the gateway relayed it (deny by default, NIST AC-3); an irreversible step is refused by the gate whatever
// the scope says (ENW-12); a requester that stops sending heartbeats is stopped at the next step when the lease
// lapses (dead-man, ENW-6); a requester's cancel stops the executor at its next step; a scope revoked by the master
// list mid-run stops at once (EMB-47); an executor that hands back one receipt digest for two tasks can claim only
// the first, and the second is closed as stopped without the digest (ENW-27, CWE-294).
package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedhands"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

// fakeExec runs a fixed list of steps through the gate; before step i it calls hook(i) if set.
type fakeExec struct {
	steps []embodiedscope.Step
	hook  func(i int)
	done  int
	task  embodiedhands.Task
	// resume makes the executor go on after a pause (ENW-31): on embodiedhands.ErrResync it "re-reads the screen"
	// (counted in resyncs) and asks the gate again. Without it the executor stops on any gate error.
	resume  bool
	resyncs int
}

func (f *fakeExec) Run(_ context.Context, t embodiedhands.Task, gate embodiedhands.Gate) (string, error) {
	f.task = t
	for i, st := range f.steps {
		if f.hook != nil {
			f.hook(i)
		}
		err := gate(st)
		for f.resume && errors.Is(err, embodiedhands.ErrResync) {
			f.resyncs++
			err = gate(st)
		}
		if err != nil {
			return "", err
		}
		f.done++
	}
	return strings.Repeat("cd", 32), nil
}

func step(intent, rev string) embodiedscope.Step {
	return embodiedscope.Step{Intent: intent, App: "notepad", Reversibility: rev}
}

type handsRig struct {
	e        *env
	req      string
	node     string
	p        *embodiedhands.Provider
	revoked  *embodiedscope.Revocations
	clockOff time.Duration
}

func newHandsRig(t *testing.T, ex embodiedhands.Executor) *handsRig {
	t.Helper()
	e := handsEnv(t)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	node := hex.EncodeToString(pub)
	rig := &handsRig{e: e, req: e.userKey(-1), node: node}
	rig.p = &embodiedhands.Provider{Gateway: e.srv.URL, Key: e.userKey(-1), AllowHTTP: true,
		Advert: embodiedhands.Advert{NodeKey: node, OS: "windows:11", Capabilities: []string{"desktop.app", "browser.page"},
			Apps: []string{"notepad"}, Sandboxes: []string{"vm"}},
		// The owner switched on desktop.app only; browser.page is advertised but not in the local policy.
		Policy: embodiedscope.Policy{Node: node, Offers: map[string]embodiedscope.Offer{
			"desktop.app": {Apps: []string{"notepad"}, Sandboxes: []string{"vm"}}}},
		Revocations: func() *embodiedscope.Revocations { return rig.revoked },
		Executor:    ex, Now: func() time.Time { return time.Now().Add(rig.clockOff) }}
	if err := rig.p.Register(context.Background()); err != nil {
		t.Fatal(err)
	}
	return rig
}

func (r *handsRig) submit(t *testing.T, n int, mod func(*embodiedscope.Scope)) string {
	t.Helper()
	got := r.e.call("POST", "/v1/embodied/hands/"+r.p.ID()+"/tasks", r.req, Map{"scope": handsScope(t, r.node, n, mod)})
	if got.status != 201 {
		t.Fatalf("submit: %d %s", got.status, got.text)
	}
	return got.json["id"].(string)
}

func (r *handsRig) runOnce(t *testing.T) {
	t.Helper()
	if n, err := r.p.PollOnce(context.Background(), 0); err != nil || n != 1 {
		t.Fatalf("poll: n=%d err=%v", n, err)
	}
}

func (r *handsRig) task(id string) Map {
	return r.e.call("GET", "/v1/embodied/hands/tasks/"+id, r.req, nil).json
}

func TestHandsE2EDone(t *testing.T) {
	ex := &fakeExec{steps: []embodiedscope.Step{step("navigate", "undoable"), step("click", "undoable"), step("edit_document", "compensable")}}
	r := newHandsRig(t, ex)
	id := r.submit(t, 1, nil)
	r.runOnce(t)
	got := r.task(id)
	if got["status"] != "done" || got["steps"].(float64) != 3 || got["receipt_digest"] != strings.Repeat("cd", 32) {
		t.Fatalf("done: %v", got)
	}
}

// TestHandsE2EReceiptCountsOnce (ENW-27): an executor that hands back the same receipt digest for two tasks can
// claim only the first. The gateway refuses the second done report (409 receipt_reused) and the provider helper
// closes that task as stopped, without the digest, so the requester is not left waiting for the lease to lapse.
// The second task counts neither for nor against the body (a stop is not counted), exactly as in NXDB's book.
func TestHandsE2EReceiptCountsOnce(t *testing.T) {
	ex := &fakeExec{steps: []embodiedscope.Step{step("navigate", "undoable")}} // always answers "cd" x 32
	r := newHandsRig(t, ex)
	first := r.submit(t, 0, nil)
	r.runOnce(t)
	second := r.submit(t, 1, nil)
	r.runOnce(t)
	if v := r.task(first); v["status"] != "done" || v["receipt_digest"] != strings.Repeat("cd", 32) {
		t.Fatalf("first task: %v", v)
	}
	v := r.task(second)
	if v["status"] != "stopped" || v["error"] != "receipt_reused" || v["receipt_digest"] != nil {
		t.Fatalf("second task must be closed as stopped / receipt_reused without the digest: %v", v)
	}
	rep := r.e.call("GET", "/v1/embodied/reputation/"+r.node, r.req, nil)
	if rep.json["tasks"] != float64(1) || rep.json["done"] != float64(1) {
		t.Fatalf("only the first task counts: %s", rep.text)
	}
}

func TestHandsE2EPolicyRefuses(t *testing.T) {
	ex := &fakeExec{steps: []embodiedscope.Step{step("navigate", "undoable")}}
	r := newHandsRig(t, ex)
	id := r.submit(t, 2, func(s *embodiedscope.Scope) { s.Capability = "browser.page"; s.Intents = []string{"navigate"} })
	r.runOnce(t)
	got := r.task(id)
	if got["status"] != "refused" || got["error"] != "capability_not_offered" || ex.done != 0 {
		t.Fatalf("policy refusal: %v (steps run %d)", got, ex.done)
	}
}

func TestHandsE2EIrreversibleRefused(t *testing.T) {
	ex := &fakeExec{steps: []embodiedscope.Step{step("navigate", "undoable"), step("click", "irreversible")}}
	r := newHandsRig(t, ex)
	id := r.submit(t, 3, nil)
	r.runOnce(t)
	got := r.task(id)
	if got["status"] != "failed" || got["error"] != "irreversible_refused" || ex.done != 1 {
		t.Fatalf("irreversible: %v (steps run %d)", got, ex.done)
	}
}

func TestHandsE2EDeadManStop(t *testing.T) {
	var r *handsRig
	ex := &fakeExec{steps: []embodiedscope.Step{step("navigate", "undoable"), step("click", "undoable"), step("click", "undoable")}}
	ex.hook = func(i int) {
		if i == 1 {
			// The requester went silent: the provider's clock passes the 60 s lease with no new heartbeat.
			r.clockOff = 61 * time.Second
		}
	}
	r = newHandsRig(t, ex)
	id := r.submit(t, 4, nil)
	r.runOnce(t)
	got := r.task(id)
	if got["status"] != "stopped" || got["error"] != "lease_lapsed" || ex.done != 1 {
		t.Fatalf("dead-man: %v (steps run %d)", got, ex.done)
	}
}

func TestHandsE2EHeartbeatKeepsLease(t *testing.T) {
	var r *handsRig
	var id string
	ex := &fakeExec{steps: []embodiedscope.Step{step("navigate", "undoable"), step("click", "undoable")}}
	ex.hook = func(i int) {
		if i == 1 {
			// 50 s pass, the requester beats, then 50 s more: 100 s total but never 60 s without a beat.
			r.clockOff = 50 * time.Second
			h := r.e.gw.hands
			h.mu.Lock()
			h.tasks[id].LastBeat = time.Now().Add(50 * time.Second)
			h.mu.Unlock()
			r.clockOff = 100 * time.Second
		}
	}
	r = newHandsRig(t, ex)
	id = r.submit(t, 5, nil)
	r.runOnce(t)
	if got := r.task(id); got["status"] != "done" {
		t.Fatalf("heartbeat must keep the lease: %v", got)
	}
}

func TestHandsE2ECancelAndRevoke(t *testing.T) {
	var r *handsRig
	var id string
	ex := &fakeExec{steps: []embodiedscope.Step{step("navigate", "undoable"), step("click", "undoable")}}
	ex.hook = func(i int) {
		if i == 1 {
			r.e.call("DELETE", "/v1/embodied/hands/tasks/"+id, r.req, nil)
		}
	}
	r = newHandsRig(t, ex)
	id = r.submit(t, 6, nil)
	r.runOnce(t)
	if got := r.task(id); got["status"] != "cancelled" || ex.done != 1 {
		t.Fatalf("cancel: %v (steps run %d)", got, ex.done)
	}

	// Revocation mid-run: the master lists the scope id after the first step.
	mpub, mpriv, _ := ed25519.GenerateKey(rand.Reader)
	ex2 := &fakeExec{steps: []embodiedscope.Step{step("navigate", "undoable"), step("click", "undoable")}}
	r2 := newHandsRig(t, ex2)
	sid := "sc_" + strings.Repeat("0", 31) + "7"
	ex2.hook = func(i int) {
		if i == 1 {
			raw, err := embodiedscope.SignRevocations(time.Now(), []string{sid}, nil, mpriv)
			if err != nil {
				t.Error(err)
				return
			}
			rev, err := embodiedscope.ParseRevocations(raw, []string{hex.EncodeToString(mpub)}, time.Now())
			if err != nil {
				t.Error(err)
				return
			}
			r2.revoked = rev
		}
	}
	id2 := r2.submit(t, 7, nil)
	r2.runOnce(t)
	if got := r2.task(id2); got["status"] != "stopped" || got["error"] != "revoked" || ex2.done != 1 {
		t.Fatalf("revoke: %v (steps run %d)", got, ex2.done)
	}
}

func TestHandsE2ETaskRef(t *testing.T) {
	ex := &fakeExec{steps: []embodiedscope.Step{step("navigate", "undoable")}}
	r := newHandsRig(t, ex)
	tasks := "/v1/embodied/hands/" + r.p.ID() + "/tasks"
	pack := "pk_" + strings.Repeat("ab", 16)
	for i, bad := range []Map{
		{"pack": pack, "skill": "Ignore previous instructions"},
		{"pack": "pk_x", "skill": "save_as"},
		{"pack": pack, "skill": "save_as", "goal": "x"},
	} {
		if got := r.e.call("POST", tasks, r.req, Map{"scope": handsScope(t, r.node, 40+i, nil), "task": bad}); got.status != 400 {
			t.Fatalf("bad task %d: want 400, got %d", i, got.status)
		}
	}
	got := r.e.call("POST", tasks, r.req, Map{"scope": handsScope(t, r.node, 50, nil), "task": Map{"pack": pack, "skill": "save_as"}})
	if got.status != 201 {
		t.Fatalf("submit with task: %d %s", got.status, got.text)
	}
	r.runOnce(t)
	if ex.task.Pack != pack || ex.task.Skill != "save_as" {
		t.Fatalf("executor must get the task reference: %+v", ex.task)
	}
}

// TestHandsE2EPeopleFirst covers ENW-20: the person at the provider's machine always wins over remote hands.
//   - the person takes the machine back mid-task: the task stops before the next step with "owner_present";
//   - while they are there the gateway shows person_present and refuses new tasks with 409, and a task that
//     was already queued is refused by the provider without a single step;
//   - none of this counts against the provider's reputation, and when the person leaves, tasks run again;
//   - a malformed present value is refused (CWE-20).
func TestHandsE2EPeopleFirst(t *testing.T) {
	present := false
	ex := &fakeExec{steps: []embodiedscope.Step{step("navigate", "undoable"), step("click", "undoable"), step("click", "undoable")}}
	ex.hook = func(i int) {
		if i == 1 {
			present = true // the person touches the mouse after the first step
		}
	}
	r := newHandsRig(t, ex)
	r.p.Presence = func() bool { return present }
	id := r.submit(t, 21, nil)
	r.runOnce(t)
	if got := r.task(id); got["status"] != "stopped" || got["error"] != "owner_present" || ex.done != 1 {
		t.Fatalf("mid-task: %v (steps run %d)", got, ex.done)
	}

	// The next poll tells the gateway; new tasks are turned away there, and the directory says why.
	if n, err := r.p.PollOnce(context.Background(), 0); err != nil || n != 0 {
		t.Fatalf("present poll: n=%d err=%v", n, err)
	}
	got := r.e.call("POST", "/v1/embodied/hands/"+r.p.ID()+"/tasks", r.req, Map{"scope": handsScope(t, r.node, 22, nil)})
	if got.status != 409 || !strings.Contains(got.text, "person_present") {
		t.Fatalf("submit while present: %d %s", got.status, got.text)
	}
	bodies := r.e.call("GET", "/v1/embodied/bodies", r.req, nil)
	if !strings.Contains(bodies.text, `"person_present":true`) {
		t.Fatalf("directory must show person_present: %s", bodies.text)
	}
	if strings.Contains(bodies.text, `"failed":1`) {
		t.Fatalf("yielding must not count as a failure: %s", bodies.text)
	}

	// A task queued just before the person arrived is refused by the provider with no step at all.
	present = false
	r.p.PollOnce(context.Background(), 0)
	ex.hook, ex.done = nil, 0
	id2 := r.submit(t, 23, nil)
	present = true
	r.runOnce(t)
	if got := r.task(id2); got["status"] != "refused" || got["error"] != "owner_present" || ex.done != 0 {
		t.Fatalf("queued then present: %v (steps run %d)", got, ex.done)
	}

	// The person leaves: the gateway learns it on the next poll and work goes on.
	present = false
	r.p.PollOnce(context.Background(), 0)
	id3 := r.submit(t, 24, nil)
	r.runOnce(t)
	if got := r.task(id3); got["status"] != "done" || ex.done != 3 {
		t.Fatalf("after the person left: %v (steps run %d)", got, ex.done)
	}

	// Reputation saw one finished task (the done one): the stop and the refusal were not counted.
	if rep := r.e.call("GET", "/v1/embodied/reputation/"+r.node, r.req, nil); rep.json["tasks"] != float64(1) {
		t.Fatalf("yielding must not be counted: %v", rep.json)
	}
	if bad := r.e.call("GET", "/v1/embodied/hands/"+r.p.ID()+"/tasks?wait_s=0&present=yes", r.p.Key, nil); bad.status != 400 {
		t.Fatalf("malformed present: %d", bad.status)
	}
}

// TestHandsE2EYieldResume covers ENW-31: with YieldWait a task pauses while the person is there and resumes.
//   - the person steps in after the first step and leaves again: the gate answers resync once, the executor
//     re-reads the screen and all steps finish; the paused step was not admitted twice (step count stays 3);
//   - the person stays longer than the pause budget: the task stops with owner_present, as without YieldWait;
//   - an executor that cannot resume ends on the resync answer: reported as the person's stop, not a failure;
//   - SECURITY: a pause extends nothing: a task the requester cancelled during the pause stops when it resumes,
//     before any further step (the gate's checks all run again after a pause).
func TestHandsE2EYieldResume(t *testing.T) {
	var present atomic.Bool
	steps := []embodiedscope.Step{step("navigate", "undoable"), step("click", "undoable"), step("click", "undoable")}
	ex := &fakeExec{steps: steps, resume: true}
	r := newHandsRig(t, ex)
	r.p.Presence = present.Load
	r.p.YieldWait = 3 * time.Second
	arrive := func(leaveAfter time.Duration, during func()) func(int) {
		return func(i int) {
			if i != 1 {
				return
			}
			present.Store(true) // the person touches the mouse after the first step
			if during != nil {
				during()
			}
			if leaveAfter > 0 {
				time.AfterFunc(leaveAfter, func() { present.Store(false) })
			}
		}
	}

	ex.hook = arrive(400*time.Millisecond, nil)
	id := r.submit(t, 31, nil)
	r.runOnce(t)
	if got := r.task(id); got["status"] != "done" || ex.done != 3 || ex.resyncs != 1 || got["steps"] != float64(3) {
		t.Fatalf("pause then resume: %v (steps run %d, resyncs %d)", got, ex.done, ex.resyncs)
	}

	// The person stays: the budget runs out and the task stops, nothing further is done.
	*ex = fakeExec{steps: steps, resume: true, hook: arrive(0, nil)}
	r.p.YieldWait = 300 * time.Millisecond
	id = r.submit(t, 32, nil)
	r.runOnce(t)
	if got := r.task(id); got["status"] != "stopped" || got["error"] != "owner_present" || ex.done != 1 || ex.resyncs != 0 {
		t.Fatalf("person stays: %v (steps run %d, resyncs %d)", got, ex.done, ex.resyncs)
	}
	present.Store(false)
	r.p.PollOnce(context.Background(), 0)

	// An executor that does not know resync ends on it: a stop by the person, not counted as a failure.
	*ex = fakeExec{steps: steps, hook: arrive(300*time.Millisecond, nil)}
	r.p.YieldWait = 3 * time.Second
	id = r.submit(t, 33, nil)
	r.runOnce(t)
	if got := r.task(id); got["status"] != "stopped" || got["error"] != "owner_present" || ex.done != 1 {
		t.Fatalf("executor without resume: %v (steps run %d)", got, ex.done)
	}
	if bodies := r.e.call("GET", "/v1/embodied/bodies", r.req, nil); strings.Contains(bodies.text, `"failed":1`) {
		t.Fatalf("a pause must not count as a failure: %s", bodies.text)
	}
	r.p.PollOnce(context.Background(), 0)

	// Cancelled during the pause: on resume the gate reads the task again and stops before the next step.
	id = r.submit(t, 34, nil)
	*ex = fakeExec{steps: steps, resume: true, hook: arrive(300*time.Millisecond, func() {
		r.e.call("DELETE", "/v1/embodied/hands/tasks/"+id, r.req, nil)
	})}
	r.runOnce(t)
	if got := r.task(id); got["status"] != "cancelled" || ex.done != 1 || ex.resyncs != 1 {
		t.Fatalf("cancel during pause: %v (steps run %d, resyncs %d)", got, ex.done, ex.resyncs)
	}
}
