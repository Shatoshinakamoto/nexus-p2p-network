// embodied_trust_e2e_test.go — end-to-end tests of ENW-15 (physical rehearsal) and ENW-5 (witnessed done) with the
// real provider helper (P2P-AI-Nodes/Go/embodiedhands) against a real gateway: a robot never moves without a passing
// rehearsal, and a witness node's signed verdict lands next to the receipt where anyone can check it. A rehearsal
// that takes longer than the lease and the gateway's idle limit no longer loses the task (ENW-PC-5).
package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedhands"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedwitness"
)

type fakeRehearser struct {
	r   embodiedwitness.Rehearsal
	err error
	n   int
}

func (f *fakeRehearser) Rehearse(context.Context, embodiedhands.Task) (embodiedwitness.Rehearsal, error) {
	f.n++
	return f.r, f.err
}

func robotRig(t *testing.T, ex embodiedhands.Executor, reh embodiedhands.Rehearser) *handsRig {
	t.Helper()
	e := handsEnv(t)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	node := hex.EncodeToString(pub)
	rig := &handsRig{e: e, req: e.userKey(-1), node: node}
	rig.p = &embodiedhands.Provider{Gateway: e.srv.URL, Key: e.userKey(-1), AllowHTTP: true,
		Advert: embodiedhands.Advert{NodeKey: node, OS: "linux", Capabilities: []string{"robot.move"}, Apps: []string{"arm1"},
			Sandboxes: []string{"device_envelope"}},
		Policy: embodiedscope.Policy{Node: node, Offers: map[string]embodiedscope.Offer{"robot.move": {Apps: []string{"arm1"},
			Sandboxes: []string{"device_envelope"}, Envelope: &embodiedscope.Envelope{MaxSpeedMMS: 100, MaxForceN: 10, Zone: "bench"}}}},
		Executor: ex, Rehearser: reh, Now: func() time.Time { return time.Now().Add(time.Duration(rig.clockOff.Load())) }}
	h := e.gw.hands
	h.mu.Lock()
	h.now = func() time.Time { return time.Now().Add(time.Duration(rig.gwOff.Load())) }
	h.mu.Unlock()
	if err := rig.p.Register(context.Background()); err != nil {
		t.Fatal(err)
	}
	return rig
}

// slowRehearser passes, after during(task id) has run: a simulator run that takes its time.
type slowRehearser struct {
	run    string
	during func(id string)
}

func (s slowRehearser) Rehearse(_ context.Context, t embodiedhands.Task) (embodiedwitness.Rehearsal, error) {
	s.during(t.ID)
	return embodiedwitness.Rehearsal{Sim: "mujoco", Run: s.run, Result: "pass"}, nil
}

// TestTrustE2ELongRehearsal (ENW-PC-5 for physical tasks): the simulator rehearsal before a move takes 120 s,
// longer than the 60 s lease and the gateway's 90 s idle limit. The provider reads its task during the rehearsal
// too, so with a heartbeat every 30 s the lease holds, the provider keeps its registration and the move is done
// and counted. SECURITY: the rehearsal is still required and named in the result (ENW-15); nothing moved before it.
func TestTrustE2ELongRehearsal(t *testing.T) {
	var r *handsRig
	ex := &fakeExec{steps: []embodiedscope.Step{{Intent: "move_robot", App: "arm1", Reversibility: "compensable"}}}
	run := strings.Repeat("5", 64)
	r = robotRig(t, ex, slowRehearser{run: run, during: func(id string) {
		if ex.done != 0 {
			t.Errorf("the arm moved before its rehearsal ended")
		}
		for k := 0; k < 4; k++ {
			r.advance(30 * time.Second)
			r.beatAndWatch(t, id)
		}
	}})
	r.p.WatchEvery = longWatch
	id := r.submit(t, 505, robotScope)
	r.runOnce(t)
	got := r.task(id)
	if got["status"] != "done" || ex.done != 1 || got["rehearsal"].(Map)["run"] != run {
		t.Fatalf("a move after a 120 s rehearsal: %v (moves %d)", got, ex.done)
	}
	if rep := r.e.call("GET", "/v1/embodied/reputation/"+r.node, r.req, nil); rep.json["done"] != float64(1) {
		t.Fatalf("the rehearsed move must count: %v", rep.json)
	}
}

func robotScope(s *embodiedscope.Scope) {
	s.Capability, s.Sandbox, s.Apps, s.Intents = "robot.move", "device_envelope", []string{"arm1"}, []string{"move_robot"}
	s.Envelope = &embodiedscope.Envelope{MaxSpeedMMS: 50, MaxForceN: 5, Zone: "bench"}
}

func TestTrustE2ERehearsal(t *testing.T) {
	moves := []embodiedscope.Step{{Intent: "move_robot", App: "arm1", Reversibility: "compensable"}}
	// No rehearser: refused, the arm never moves.
	ex := &fakeExec{steps: moves}
	r := robotRig(t, ex, nil)
	id := r.submit(t, 501, robotScope)
	r.runOnce(t)
	if got := r.task(id); got["status"] != "refused" || got["error"] != "no_rehearsal" || ex.done != 0 {
		t.Fatalf("no rehearser: %v (moves %d)", got, ex.done)
	}
	// Failed rehearsal: refused, the record is kept, the arm never moves.
	run := strings.Repeat("4", 64)
	fail := &fakeRehearser{r: embodiedwitness.Rehearsal{Sim: "mujoco", Run: run, Result: "fail"}}
	ex2 := &fakeExec{steps: moves}
	r2 := robotRig(t, ex2, fail)
	id2 := r2.submit(t, 502, robotScope)
	r2.runOnce(t)
	if got := r2.task(id2); got["status"] != "refused" || got["error"] != "rehearsal_failed" || ex2.done != 0 || got["rehearsal"] == nil {
		t.Fatalf("failed rehearsal: %v (moves %d)", got, ex2.done)
	}
	// Rehearser error: refused.
	ex3 := &fakeExec{steps: moves}
	r3 := robotRig(t, ex3, &fakeRehearser{err: errors.New("sim crashed")})
	id3 := r3.submit(t, 503, robotScope)
	r3.runOnce(t)
	if got := r3.task(id3); got["status"] != "refused" || ex3.done != 0 {
		t.Fatalf("rehearser error: %v", got)
	}
	// Passing rehearsal: the arm moves and the receipt names the simulator run.
	pass := &fakeRehearser{r: embodiedwitness.Rehearsal{Sim: "mujoco", Run: run, Result: "pass"}}
	ex4 := &fakeExec{steps: moves}
	r4 := robotRig(t, ex4, pass)
	id4 := r4.submit(t, 504, robotScope)
	r4.runOnce(t)
	got := r4.task(id4)
	if got["status"] != "done" || ex4.done != 1 || got["rehearsal"].(Map)["run"] != run || pass.n != 1 {
		t.Fatalf("rehearsed move: %v", got)
	}
}

type fakeChecker struct{ holds bool }

func (f fakeChecker) Check(context.Context, embodiedwitness.Criterion) (bool, error) {
	return f.holds, nil
}

func TestTrustE2EWitness(t *testing.T) {
	ex := &fakeExec{steps: []embodiedscope.Step{step("navigate", "undoable")}}
	r := newHandsRig(t, ex)
	id := r.submit(t, 601, nil)
	r.runOnce(t)
	wpub, wpriv, _ := ed25519.GenerateKey(rand.Reader)
	wnode := hex.EncodeToString(wpub)
	w := &embodiedhands.Provider{Gateway: r.e.srv.URL, Key: r.e.userKey(-1), AllowHTTP: true,
		Advert: embodiedhands.Advert{NodeKey: wnode, OS: "linux", Capabilities: []string{"browser.page"}, Apps: []string{"firefox"},
			Sandboxes: []string{"vm"}, Witness: true},
		Policy:  embodiedscope.Policy{Node: wnode},
		Witness: &embodiedhands.Witness{Key: wpriv, Checker: fakeChecker{holds: true}}}
	if err := w.Register(context.Background()); err != nil {
		t.Fatal(err)
	}
	crit := Map{"kind": "page_contains", "url": "https://example.org/notes", "value": "meeting notes saved"}
	if a := r.e.call("POST", "/v1/embodied/hands/tasks/"+id+"/witness", r.req, Map{"witness": w.ID(), "criterion": crit}); a.status != 200 {
		t.Fatalf("ask: %d %s", a.status, a.text)
	}
	if n, err := w.WitnessOnce(context.Background()); err != nil || n != 1 {
		t.Fatalf("witness once: %d %v", n, err)
	}
	got := r.task(id)
	ws, _ := got["witnesses"].([]any)
	if len(ws) != 1 {
		t.Fatalf("witnesses: %v", got)
	}
	rec := ws[0].(Map)
	st := embodiedwitness.Statement{Task: id, Receipt: got["receipt_digest"].(string), Verdict: rec["verdict"].(string),
		Criterion: embodiedwitness.Criterion{Kind: "page_contains", URL: "https://example.org/notes", Value: "meeting notes saved"}}
	if rec["verdict"] != "confirmed" || embodiedwitness.Verify(st, rec["node_key"].(string), rec["sig"].(string)) != nil {
		t.Fatalf("co-signature: %v", rec)
	}
	if n, _ := w.WitnessOnce(context.Background()); n != 0 {
		t.Fatal("answered check must not come back")
	}
}
