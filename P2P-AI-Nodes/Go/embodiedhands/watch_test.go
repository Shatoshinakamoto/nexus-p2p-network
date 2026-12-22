// watch_test.go -- unit tests of the task watch and the step gate (watch.go, fix for the PC check ENW-PC-5). They
// run the provider's handle() against a small fake gateway; the tests with the real gateway (a step 150 s after the
// last one, a 120 s pause, pauses that end on cancel, silence and scope end) are in
// P2P-AI-Gateways/Go/internal/gateway/embodied_hands_e2e_test.go.
//
// Covers:
//   - the watch interval: a third of the lease, at most 30 s, never below 100 ms, a longer value set is ignored;
//   - SECURITY: an executor that was refused a step is reported as stopped even when it returns no error, while a
//     stop that only the watch saw after the last step leaves a finished task done (CWE-636);
//   - SECURITY: a watch read without an answer (500) neither stops the task nor renews anything (fail closed), and
//     a 404 (the gateway no longer knows the task) ends it;
//   - a heartbeat that arrives after the lease has lapsed does not revive it, and the word is lease_lapsed also
//     when a revocation list is configured (it used to be reported as "revoked");
//   - after the provider stopped a task itself the watch keeps reading while the executor finishes its step, so
//     the provider keeps its registration until it can report;
//   - SECURITY: a gateway that accepts a watch read and then says nothing cannot hold a paused task past its lease
//     (bounded read, CWE-613).
package embodiedhands

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

func TestWatchEvery(t *testing.T) {
	for _, c := range []struct {
		lease, set, want time.Duration
	}{
		{10 * time.Second, 0, 10 * time.Second / 3},
		{60 * time.Second, 0, 20 * time.Second},
		{120 * time.Second, 0, 30 * time.Second}, // capped: three reads inside the gateway's 90 s
		{600 * time.Second, 0, 30 * time.Second},
		{60 * time.Second, 2 * time.Second, 2 * time.Second}, // the owner may read more often
		{60 * time.Second, time.Hour, 20 * time.Second},      // but never less often than the default
		{60 * time.Second, time.Millisecond, 100 * time.Millisecond},
		{60 * time.Second, -time.Second, 20 * time.Second},
	} {
		if got := watchEvery(c.lease, c.set); got != c.want {
			t.Errorf("watchEvery(%v, %v) = %v, want %v", c.lease, c.set, got, c.want)
		}
	}
}

// fakeGateway answers task reads with a status and a heartbeat time the test sets, and keeps the reports.
type fakeGateway struct {
	t   *testing.T
	srv *httptest.Server

	mu      sync.Mutex
	status  string // task status in the answer
	beat    int64  // last_beat_ms in the answer
	code    int    // HTTP status of task reads; 0 = 200
	reads   int    // task reads so far
	reports []map[string]any
	// hang, when set, makes every task read wait without an answer until the caller gives up or the test ends.
	hang    bool
	release chan struct{} // closed at the end of the test, so a hanging read never blocks the server's Close
}

func newFakeGateway(t *testing.T) *fakeGateway {
	g := &fakeGateway{t: t, status: "running", release: make(chan struct{})}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		if g.hang && r.Method == http.MethodGet {
			g.reads++
			g.mu.Unlock()
			select { // say nothing, as a gateway that accepted the request and then stalled
			case <-r.Context().Done():
			case <-g.release:
			}
			return
		}
		defer g.mu.Unlock()
		if r.Method == http.MethodPost {
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 4<<10))
			m := map[string]any{}
			_ = json.Unmarshal(raw, &m)
			g.reports = append(g.reports, m)
			_, _ = io.WriteString(w, "{}")
			return
		}
		g.reads++
		if g.code != 0 {
			w.WriteHeader(g.code)
			_, _ = io.WriteString(w, "{}")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "ht_00000000000000aa", "status": g.status, "last_beat_ms": g.beat})
	}))
	t.Cleanup(g.srv.Close)
	t.Cleanup(func() { close(g.release) }) // runs before Close (cleanups run last in, first out)
	return g
}

func (g *fakeGateway) set(f func(g *fakeGateway)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	f(g)
}

// awaitReads waits until n more task reads have been answered. Two reads mean the provider has applied at least
// the first of them.
func (g *fakeGateway) awaitReads(n int) {
	g.t.Helper()
	g.mu.Lock()
	want := g.reads + n
	g.mu.Unlock()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		g.mu.Lock()
		ok := g.reads >= want
		g.mu.Unlock()
		if ok {
			return
		}
	}
	g.t.Errorf("the provider did not read the task %d more time(s) within 10 s", n)
}

// report returns the one report the provider sent.
func (g *fakeGateway) report() map[string]any {
	g.t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.reports) != 1 {
		g.t.Fatalf("want exactly one report, got %v", g.reports)
	}
	return g.reports[0]
}

type funcExec func(gate Gate) (string, error)

func (f funcExec) Run(_ context.Context, _ Task, gate Gate) (string, error) { return f(gate) }

// watchRig is a provider wired to a fake gateway, with a clock the test can move.
type watchRig struct {
	g   *fakeGateway
	p   *Provider
	off atomic.Int64 // the provider's clock: the real clock plus this many nanoseconds
	wt  wireTask
}

// newWatchRig builds a provider that offers notepad and one signed task for it (60 s lease, 5 steps).
func newWatchRig(t *testing.T, ex funcExec) *watchRig {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	node := hex.EncodeToString(pub)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	signed, err := embodiedscope.Sign(embodiedscope.Scope{V: 1, ID: "sc_" + strings.Repeat("0", 31) + "1", Node: node,
		Capability: "desktop.app", Apps: []string{"notepad"}, Intents: []string{"navigate", "click"},
		MaxReversible: embodiedscope.Undoable, Sandbox: "vm", MaxSteps: 5, LeaseS: 60,
		IssuedAt: now.Add(-time.Second).UnixMilli(), NotAfter: now.Add(10 * time.Minute).UnixMilli(),
		VaultHandles: []string{}, RequesterNonce: strings.Repeat("0f", 16)}, priv)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(signed)
	r := &watchRig{g: newFakeGateway(t)}
	r.g.beat = now.UnixMilli()
	// SECURITY-WARNING: AllowHTTP is for this loopback test server only (INSECURE - DEV ONLY).
	r.p = &Provider{Gateway: r.g.srv.URL, Key: "test", AllowHTTP: true, id: "hp_0000000000000001",
		Policy: embodiedscope.Policy{Node: node, Offers: map[string]embodiedscope.Offer{
			"desktop.app": {Apps: []string{"notepad"}, Sandboxes: []string{"vm"}}}},
		Executor: ex, WatchEvery: watchMin,
		Now: func() time.Time { return time.Now().Add(time.Duration(r.off.Load())) }}
	r.wt = wireTask{ID: "ht_00000000000000aa", Status: "running", Scope: raw, Beat: now.UnixMilli()}
	return r
}

var click = embodiedscope.Step{Intent: "click", App: "notepad", Reversibility: embodiedscope.Undoable}

// TestGateRefusalIsNeverDone: what the provider reports depends on whether the executor was refused a step, not on
// what the executor returns.
func TestGateRefusalIsNeverDone(t *testing.T) {
	// The requester cancels after the last step, while the executor still writes its receipt. Every step was
	// admitted, so the work is reported as done (the real gateway refuses the report of a cancelled task anyway).
	var r *watchRig
	r = newWatchRig(t, func(gate Gate) (string, error) {
		if err := gate(click); err != nil {
			return "", err
		}
		r.g.set(func(g *fakeGateway) { g.status = "cancelled" })
		// The watch reads the cancel and ends (one more read, then none). The short sleep lets it note the stop;
		// the report must be "done" whether it has or not, so the test cannot flake on it.
		r.g.awaitReads(1)
		time.Sleep(100 * time.Millisecond)
		return strings.Repeat("ab", 32), nil
	})
	r.p.handle(context.Background(), r.wt)
	if got := r.g.report(); got["status"] != "done" || got["steps"] != float64(1) {
		t.Fatalf("a finished task must stay done: %v", got)
	}

	// SECURITY: an executor that is refused a step and returns no error is still reported as stopped.
	r = newWatchRig(t, func(gate Gate) (string, error) {
		if err := gate(click); err != nil {
			return "", err
		}
		r.g.set(func(g *fakeGateway) { g.status = "cancelled" })
		if err := gate(click); err != ErrStopped {
			t.Errorf("gate after a cancel: %v", err)
		}
		return strings.Repeat("ab", 32), nil // swallows the refusal
	})
	r.p.handle(context.Background(), r.wt)
	if got := r.g.report(); got["status"] != "stopped" || got["error"] != "stopped" || got["steps"] != float64(1) {
		t.Fatalf("a refused executor must never be reported as done: %v", got)
	}
}

// TestWatchReadWithoutAnswer: a failing watch read is not an order to stop and not a renewal; a 404 is the
// gateway's word that the task is gone.
func TestWatchReadWithoutAnswer(t *testing.T) {
	var r *watchRig
	r = newWatchRig(t, func(gate Gate) (string, error) {
		if err := gate(click); err != nil {
			return "", err
		}
		r.g.set(func(g *fakeGateway) { g.code = http.StatusInternalServerError })
		r.g.awaitReads(3)
		r.g.set(func(g *fakeGateway) { g.code = 0 })
		return "", gate(click) // the gateway answers again: the task goes on
	})
	r.p.handle(context.Background(), r.wt)
	if got := r.g.report(); got["status"] != "done" || got["steps"] != float64(2) {
		t.Fatalf("a watch read without an answer must not stop the task: %v", got)
	}

	// SECURITY: without an answer nothing is renewed either: when the gateway stays silent past the lease, the
	// task ends (fail closed), although the requester may well have gone on sending heartbeats.
	r = newWatchRig(t, func(gate Gate) (string, error) {
		if err := gate(click); err != nil {
			return "", err
		}
		r.g.set(func(g *fakeGateway) { g.code = http.StatusInternalServerError })
		r.off.Add(int64(61 * time.Second))
		r.g.awaitReads(2)
		r.g.set(func(g *fakeGateway) { g.code, g.beat = 0, r.p.now().UnixMilli() })
		return "", gate(click)
	})
	r.p.handle(context.Background(), r.wt)
	if got := r.g.report(); got["status"] != "stopped" || got["error"] != "lease_lapsed" || got["steps"] != float64(1) {
		t.Fatalf("a lease must lapse while the gateway does not answer: %v", got)
	}

	// A 404 is an answer: the gateway no longer knows the task. The person is at the machine here, so the gate
	// waits and reads nothing itself; only the watch can end that wait, and it must, long before the pause budget.
	var present atomic.Bool
	r = newWatchRig(t, func(gate Gate) (string, error) {
		if err := gate(click); err != nil {
			return "", err
		}
		present.Store(true)
		r.g.set(func(g *fakeGateway) { g.code = http.StatusNotFound })
		return "", gate(click)
	})
	r.p.Presence, r.p.YieldWait = present.Load, 30*time.Second
	start := time.Now()
	r.p.handle(context.Background(), r.wt)
	if got := r.g.report(); got["status"] != "stopped" || got["error"] != "stopped" || got["steps"] != float64(1) {
		t.Fatalf("a task the gateway no longer knows must end: %v", got)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("the watch must end the pause at once, it took %v", took)
	}
}

// TestLapsedLeaseStaysLapsed: a heartbeat that arrives after the lease has lapsed does not revive it (dead-man,
// ENW-6), at the gate and in the watch, and the word is the lease's own although a revocation list is configured.
func TestLapsedLeaseStaysLapsed(t *testing.T) {
	for name, every := range map[string]time.Duration{"gate": time.Hour, "watch": watchMin} {
		var r *watchRig
		r = newWatchRig(t, func(gate Gate) (string, error) {
			if err := gate(click); err != nil {
				return "", err
			}
			// 61 s without a heartbeat, then one arrives.
			r.off.Add(int64(61 * time.Second))
			r.g.set(func(g *fakeGateway) { g.beat = r.p.now().UnixMilli() })
			if every == watchMin {
				r.g.awaitReads(2)
			}
			return "", gate(click)
		})
		r.p.WatchEvery = every // an hour is ignored (the default of 20 s applies): the gate sees the late heartbeat first
		r.p.Revocations = func() *embodiedscope.Revocations { return nil }
		r.p.handle(context.Background(), r.wt)
		if got := r.g.report(); got["status"] != "stopped" || got["error"] != "lease_lapsed" || got["steps"] != float64(1) {
			t.Fatalf("%s: a late heartbeat must not revive a lapsed lease: %v", name, got)
		}
	}
}

// TestWatchReadsUntilExecutorReturns: the provider stopped the task itself (the lease lapsed) but its executor is
// still inside a step. The watch goes on reading, which is the provider's sign of life until it can report.
func TestWatchReadsUntilExecutorReturns(t *testing.T) {
	var r *watchRig
	r = newWatchRig(t, func(gate Gate) (string, error) {
		if err := gate(click); err != nil {
			return "", err
		}
		r.off.Add(int64(61 * time.Second)) // no heartbeat: the watch sees the lease lapse
		r.g.awaitReads(2)
		r.g.awaitReads(3) // ... and keeps reading while the "step" goes on
		return "", gate(click)
	})
	r.p.handle(context.Background(), r.wt)
	if got := r.g.report(); got["status"] != "stopped" || got["error"] != "lease_lapsed" {
		t.Fatalf("%v", got)
	}
	// After the executor returned nothing reads any more.
	r.g.mu.Lock()
	before := r.g.reads
	r.g.mu.Unlock()
	time.Sleep(4 * watchMin)
	r.g.mu.Lock()
	after := r.g.reads
	r.g.mu.Unlock()
	if after != before {
		t.Fatalf("the watch must end with the task: %d reads after the report", after-before)
	}
}

// TestWatchSilentGatewayCannotHoldAPause: the person is at the machine and the task is paused. The gateway accepts
// the watch's reads and then says nothing, and the requester's lease runs out. The pause must end with the lease,
// within the bound of one watch read, not when the HTTP client gives up 40 s later.
func TestWatchSilentGatewayCannotHoldAPause(t *testing.T) {
	var r *watchRig
	var took time.Duration
	r = newWatchRig(t, func(gate Gate) (string, error) {
		if err := gate(click); err != nil {
			return "", err
		}
		r.g.set(func(g *fakeGateway) { g.hang = true })
		r.g.awaitReads(1)                  // a watch read is hanging now
		r.off.Add(int64(61 * time.Second)) // the 60 s lease is over, no heartbeat was seen
		start := time.Now()
		err := gate(click) // the person is there: this gate call pauses
		took = time.Since(start)
		if err != embodiedscope.ErrLease {
			t.Errorf("a pause whose lease ran out must end with lease_lapsed, got %v", err)
		}
		return "", err
	})
	var here atomic.Bool
	r.p.Presence = func() bool { return here.Load() }
	r.p.YieldWait = 5 * time.Minute
	// The person arrives after the first step: the first gate call must still admit it.
	inner := r.p.Executor.(funcExec)
	r.p.Executor = funcExec(func(gate Gate) (string, error) {
		return inner(func(st embodiedscope.Step) error {
			err := gate(st)
			here.Store(true)
			return err
		})
	})
	r.p.handle(context.Background(), r.wt)
	// The bound of a watch read is 2 s here (watchReadMin); the HTTP client's own timeout is 40 s.
	if took > 15*time.Second {
		t.Fatalf("the silent gateway held the pause for %v", took)
	}
	if got := r.g.report(); got["status"] != "stopped" || got["error"] != "lease_lapsed" || got["steps"] != float64(1) {
		t.Fatalf("want stopped / lease_lapsed after one step, got %v", got)
	}
}

func TestWatchReadWait(t *testing.T) {
	for _, c := range []struct{ every, want time.Duration }{
		{100 * time.Millisecond, 2 * time.Second},
		{10 * time.Second / 3, 10 * time.Second / 3},
		{20 * time.Second, 10 * time.Second},
		{30 * time.Second, 10 * time.Second},
	} {
		if got := watchReadWait(c.every); got != c.want {
			t.Errorf("watchReadWait(%v) = %v, want %v", c.every, got, c.want)
		}
	}
}
