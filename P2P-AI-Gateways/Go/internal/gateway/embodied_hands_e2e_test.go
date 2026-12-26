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
//
// Long tasks and long pauses (found by the PC check ENW-PC-5, tests at the end of the file): a step that comes 150 s
// after the one before it, longer than the lease and than the gateway's 90 s idle limit, still ends as done and
// counts; a pause of 120 s for the person resumes; a pause ends at once when the requester cancels, goes silent
// (dead-man) or the scope ends, so a paused task never holds the body past what the requester allowed (CWE-613).
// A provider the gateway dropped after 90 s of silence registers again under a new id and takes tasks again, and
// its new registration ends when the first one would have.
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

// handsRig is one gateway with one provider. Its clocks are offsets on the real clock so that signed scopes stay
// valid; they are atomic because the provider's watch reads them on its own goroutine.
type handsRig struct {
	e    *env
	req  string
	node string
	p    *embodiedhands.Provider
	// revoked is the revocation list the provider's owner holds (nil = none).
	revoked atomic.Pointer[embodiedscope.Revocations]
	// clockOff moves the provider's clock only (nanoseconds); gwOff moves the gateway's. advance moves both.
	clockOff atomic.Int64
	gwOff    atomic.Int64
	gwLast   atomic.Int64 // the last time that gwNow gave out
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
		Revocations: func() *embodiedscope.Revocations { return rig.revoked.Load() },
		Executor:    ex, Now: func() time.Time { return time.Now().Add(time.Duration(rig.clockOff.Load())) }}
	h := e.gw.hands
	h.mu.Lock()
	h.now = rig.gwNow
	h.mu.Unlock()
	if err := rig.p.Register(context.Background()); err != nil {
		t.Fatal(err)
	}
	return rig
}

// gwNow is the gateway's clock. It never gives the same time twice, although the clock of Windows moves in steps of up to
// 15 ms, so awaitSign can tell which of two things came first.
func (r *handsRig) gwNow() time.Time {
	for {
		last := r.gwLast.Load()
		now := max(time.Now().Add(time.Duration(r.gwOff.Load())).UnixNano(), last+1)
		if r.gwLast.CompareAndSwap(last, now) {
			return time.Unix(0, now)
		}
	}
}

// advance moves the provider's and the gateway's clock forward together.
func (r *handsRig) advance(d time.Duration) {
	r.clockOff.Add(int64(d))
	r.gwOff.Add(int64(d))
}

// beatAndWatch sends the requester's heartbeat for task id and waits until the provider's watch has read the task
// after it (seen at the gateway as the provider's newest sign of life), so the provider knows this heartbeat.
func (r *handsRig) beatAndWatch(t *testing.T, id string) {
	t.Helper()
	if got := r.e.call("POST", "/v1/embodied/hands/tasks/"+id+"/heartbeat", r.req, nil); got.status != 200 {
		t.Errorf("heartbeat: %d %s", got.status, got.text)
		return
	}
	r.awaitWatch(t)
}

// awaitWatch waits until the provider has read its task at the gateway after this call began.
func (r *handsRig) awaitWatch(t *testing.T) {
	t.Helper()
	r.awaitSign(t, r.gwNow())
}

// awaitSign waits until the provider has shown the gateway that it is alive after mark, a time of gwNow.
func (r *handsRig) awaitSign(t *testing.T, mark time.Time) {
	t.Helper()
	h := r.e.gw.hands
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		h.mu.Lock()
		p := h.providers[r.p.ID()]
		seen := p != nil && p.LastPoll.After(mark)
		h.mu.Unlock()
		if seen {
			return
		}
	}
	t.Errorf("the provider's watch did not read the task within 30 s")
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
			r.clockOff.Store(int64(61 * time.Second))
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
			r.clockOff.Store(int64(50 * time.Second))
			h := r.e.gw.hands
			h.mu.Lock()
			h.tasks[id].LastBeat = time.Now().Add(50 * time.Second)
			h.mu.Unlock()
			r.clockOff.Store(int64(100 * time.Second))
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
			r2.revoked.Store(rev)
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

// longWatch is the watch interval of the tests below: the shortest the provider accepts, so a test needs only a
// fraction of a second of real time for minutes on the test clocks.
const longWatch = 100 * time.Millisecond

// TestHandsE2ELongStep (ENW-PC-5, both bugs without a pause): the second step comes 150 s after the first. That is
// longer than the 60 s lease and longer than the 90 s a gateway waits for a provider's sign of life, and the
// provider cannot poll while it works. The requester sends a heartbeat every 30 s the whole time.
//   - the lease follows the heartbeats, so the late step is admitted (before: lease_lapsed);
//   - the provider's reads of its running task keep its registration, so the report is accepted and the task counts
//     for its reputation (before: stopped / provider_gone and nothing counted).
func TestHandsE2ELongStep(t *testing.T) {
	var r *handsRig
	var id string
	ex := &fakeExec{steps: []embodiedscope.Step{step("navigate", "undoable"), step("click", "undoable")}}
	ex.hook = func(i int) {
		if i != 1 {
			return
		}
		for k := 0; k < 5; k++ {
			r.advance(30 * time.Second)
			r.beatAndWatch(t, id)
		}
	}
	r = newHandsRig(t, ex)
	r.p.WatchEvery = longWatch
	id = r.submit(t, 41, nil)
	r.runOnce(t)
	if got := r.task(id); got["status"] != "done" || got["steps"] != float64(2) || ex.done != 2 {
		t.Fatalf("a step 150 s after the last one, with heartbeats: %v (steps run %d)", got, ex.done)
	}
	if bodies := r.e.call("GET", "/v1/embodied/bodies", r.req, nil); !strings.Contains(bodies.text, r.p.ID()) {
		t.Fatalf("the working provider must still be registered: %s", bodies.text)
	}
	if rep := r.e.call("GET", "/v1/embodied/reputation/"+r.node, r.req, nil); rep.json["tasks"] != float64(1) || rep.json["done"] != float64(1) {
		t.Fatalf("the long task must count: %v", rep.json)
	}
}

// TestHandsE2ELongPause (ENW-PC-5, bug 2): the person takes the machine after the first step and keeps it for
// 120 s, with a heartbeat from the requester every 30 s. When the person leaves, the task resumes and finishes.
// SECURITY: nothing was done during the pause (one resync, three steps in all), and the pause was inside the
// budget the owner set (YieldWait).
func TestHandsE2ELongPause(t *testing.T) {
	var present atomic.Bool
	var r *handsRig
	var id string
	steps := []embodiedscope.Step{step("navigate", "undoable"), step("click", "undoable"), step("click", "undoable")}
	ex := &fakeExec{steps: steps, resume: true}
	paused := make(chan struct{})
	ex.hook = func(i int) {
		if i != 1 {
			return
		}
		present.Store(true) // the person touches the mouse after the first step
		go func() {
			defer close(paused)
			for k := 0; k < 4; k++ {
				r.advance(30 * time.Second)
				r.beatAndWatch(t, id)
			}
			present.Store(false)
		}()
	}
	r = newHandsRig(t, ex)
	r.p.Presence = present.Load
	r.p.YieldWait = 60 * time.Second // real time; the pause below takes well under a second of it
	r.p.WatchEvery = longWatch
	id = r.submit(t, 42, nil)
	r.runOnce(t)
	<-paused
	if got := r.task(id); got["status"] != "done" || got["steps"] != float64(3) || ex.done != 3 || ex.resyncs != 1 {
		t.Fatalf("a 120 s pause with heartbeats: %v (steps run %d, resyncs %d)", got, ex.done, ex.resyncs)
	}
	if rep := r.e.call("GET", "/v1/embodied/reputation/"+r.node, r.req, nil); rep.json["done"] != float64(1) {
		t.Fatalf("the paused task must count once it is done: %v", rep.json)
	}
}

// TestHandsE2EPauseEnds (ENW-PC-5): a paused task does not hold the body until the person leaves. It ends at once
// when the requester cancels, when the requester goes silent for longer than the lease (dead-man, ENW-6) and when
// the scope ends. In each case the person is still at the machine, the pause budget (60 s of real time) is far from
// used up, and no further step is taken.
func TestHandsE2EPauseEnds(t *testing.T) {
	steps := []embodiedscope.Step{step("navigate", "undoable"), step("click", "undoable"), step("click", "undoable")}
	cases := []struct {
		name string
		// scope changes the task's scope (nil = the default: 60 s lease, valid for 10 minutes).
		scope func(*embodiedscope.Scope)
		// during runs while the task is paused.
		during func(t *testing.T, r *handsRig, id string)
		status string
		word   any
	}{
		{"cancelled", nil, func(_ *testing.T, r *handsRig, id string) {
			r.e.call("DELETE", "/v1/embodied/hands/tasks/"+id, r.req, nil)
		}, "cancelled", "cancelled_by_requester"},
		{"requester silent", nil, func(_ *testing.T, r *handsRig, _ string) {
			r.advance(61 * time.Second) // no heartbeat: the 60 s lease lapses
		}, "stopped", "lease_lapsed"},
		{"scope ended", func(s *embodiedscope.Scope) {
			s.NotAfter = time.Now().Add(100 * time.Second).UnixMilli()
		}, func(t *testing.T, r *handsRig, id string) {
			// Heartbeats keep the lease, so it is the scope's own end that stops the task.
			for k := 0; k < 3; k++ {
				r.advance(30 * time.Second)
				r.beatAndWatch(t, id)
			}
			r.advance(11 * time.Second)
		}, "expired", "scope_expired"},
	}
	for n, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var present atomic.Bool
			var r *handsRig
			var id string
			ex := &fakeExec{steps: steps, resume: true}
			acted := make(chan struct{})
			ex.hook = func(i int) {
				if i != 1 {
					return
				}
				present.Store(true) // the person arrives after the first step and stays
				go func() {
					defer close(acted)
					c.during(t, r, id)
				}()
			}
			r = newHandsRig(t, ex)
			r.p.Presence = present.Load
			r.p.YieldWait = 60 * time.Second
			r.p.WatchEvery = longWatch
			id = r.submit(t, 50+n, c.scope)
			start := time.Now()
			r.runOnce(t)
			took := time.Since(start)
			<-acted
			got := r.task(id)
			if got["status"] != c.status || got["error"] != c.word || ex.done != 1 || ex.resyncs != 0 {
				t.Fatalf("%v (steps run %d, resyncs %d)", got, ex.done, ex.resyncs)
			}
			// The pause budget is 60 s; ending "at once" means long before that.
			if took > 20*time.Second {
				t.Fatalf("the pause ended only after %v", took)
			}
			if rep := r.e.call("GET", "/v1/embodied/reputation/"+r.node, r.req, nil); rep.json["tasks"] != float64(0) {
				t.Fatalf("a task that was stopped during a pause must not count: %v", rep.json)
			}
		})
	}
}

// TestHandsE2EComesBack: the provider's machine sleeps for 91 s, so the gateway drops it. Before, the provider went
// on polling the dropped id for ever and never got a task again. Now Serve registers again, under a new id, and a
// task for that id runs.
// SECURITY: coming back does not extend the offer. The owner offered the body for 2 hours (the default) and the
// new registration ends when the first one would have (consent with an end, CWE-613).
func TestHandsE2EComesBack(t *testing.T) {
	ex := &fakeExec{steps: []embodiedscope.Step{step("navigate", "undoable")}}
	r := newHandsRig(t, ex)
	first := r.p.ID()
	h := r.e.gw.hands
	h.mu.Lock()
	firstEnd := h.providers[first].Expires
	h.mu.Unlock()
	again := make(chan string, 1)
	r.p.OnRegister = func(id string) { again <- id }
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	began := r.gwNow() // before the first poll, which waits for a task and would be the last one for a while
	go func() { ended <- r.p.Serve(ctx) }()
	r.awaitSign(t, began) // the provider is polling

	r.advance(91 * time.Second) // the machine sleeps: no sign of life for 91 s
	if bodies := r.e.call("GET", "/v1/embodied/bodies", r.req, nil); strings.Contains(bodies.text, first) {
		t.Fatalf("a provider that was silent for 91 s must be dropped: %s", bodies.text)
	}
	var second string
	select {
	case second = <-again:
	case <-time.After(20 * time.Second):
		t.Fatal("the provider did not register again")
	}
	if second == first || second != r.p.ID() {
		t.Fatalf("the provider must come back under a new id: first %s, new %s", first, second)
	}
	h.mu.Lock()
	secondEnd := h.providers[second].Expires
	h.mu.Unlock()
	if secondEnd.After(firstEnd.Add(5 * time.Second)) {
		t.Fatalf("the new registration must end when the first one would have: first %v, new %v", firstEnd, secondEnd)
	}
	if secondEnd.Before(firstEnd.Add(-time.Minute)) {
		t.Fatalf("the new registration must last for the rest of the offer: first %v, new %v", firstEnd, secondEnd)
	}

	// The old id is gone for good, the new one takes a task.
	old := r.e.call("POST", "/v1/embodied/hands/"+first+"/tasks", r.req, Map{"scope": handsScope(t, r.node, 61, nil)})
	if old.status != 404 {
		t.Fatalf("a task for the dropped id: want 404, got %d", old.status)
	}
	sub := r.e.call("POST", "/v1/embodied/hands/"+second+"/tasks", r.req, Map{"scope": handsScope(t, r.node, 62, func(s *embodiedscope.Scope) {
		// The scope starts on the test clocks, which the sleep moved forward.
		now := h.now()
		s.IssuedAt, s.NotAfter = now.Add(-time.Second).UnixMilli(), now.Add(10*time.Minute).UnixMilli()
	})})
	if sub.status != 201 {
		t.Fatalf("a task for the new id: %d %s", sub.status, sub.text)
	}
	id := sub.json["id"].(string)
	var got Map
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if got = r.task(id); got["status"] == "done" {
			break
		}
	}
	if got["status"] != "done" {
		t.Fatalf("the provider that came back must run tasks again: %v", got)
	}
	cancel()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("Serve after cancel: %v", err)
	}
}
