// requesters_test.go -- tests of Provider.Requesters (requesters.go, ENW-37) against the fake gateway of watch_test.go.
//
// Security coverage: a requester that is not on the owner's list is refused before any step (NIST AC-3); a list that is
// empty or cannot be read allows nobody (CWE-636); Policy.Requesters still counts; a requester taken off the list in the
// middle of a task is stopped at the next step, and while the task is paused for the person without waiting for them
// (CWE-613); the reports carry the fixed word only (CWE-209).
package embodiedhands

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

// requesterOf returns the key that signed the rig's task.
func requesterOf(t *testing.T, r *watchRig) string {
	t.Helper()
	s, err := embodiedscope.Parse(r.wt.Scope)
	if err != nil {
		t.Fatal(err)
	}
	return s.Requester
}

func TestRequestersAtTheStart(t *testing.T) {
	other := strings.Repeat("cd", 32)
	for name, c := range map[string]struct {
		list   func(key string) ([]string, error) // nil = Requesters not set
		policy []string
		runs   bool
	}{
		"no list":                        {nil, nil, true},
		"on the list":                    {func(k string) ([]string, error) { return []string{other, k}, nil }, nil, true},
		"another key":                    {func(string) ([]string, error) { return []string{other}, nil }, nil, false},
		"an empty list":                  {func(string) ([]string, error) { return nil, nil }, nil, false},
		"a list that is not readable":    {func(k string) ([]string, error) { return []string{k}, errors.New("C:\\secret") }, nil, false},
		"on the list, not in the policy": {func(k string) ([]string, error) { return []string{k}, nil }, []string{other}, false},
	} {
		ran := false
		r := newWatchRig(t, func(gate Gate) (string, error) { ran = true; return "", gate(click) })
		key := requesterOf(t, r)
		if c.list != nil {
			r.p.Requesters = func() ([]string, error) { return c.list(key) }
		}
		r.p.Policy.Requesters = c.policy
		r.p.handle(context.Background(), r.wt)
		got := r.g.report()
		want := map[string]any{"status": "done", "error": nil, "steps": float64(1)}
		if !c.runs {
			want = map[string]any{"status": "refused", "error": "requester_not_allowed", "steps": float64(0)}
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %s = %v, want %v (%v)", name, k, got[k], v, got)
			}
		}
		if ran != c.runs {
			t.Errorf("%s: the executor ran = %v", name, ran)
		}
	}
}

func TestRequesterRemovedDuringATask(t *testing.T) {
	for _, paused := range []bool{false, true} {
		var removed, present atomic.Bool
		var r *watchRig
		start := time.Now()
		r = newWatchRig(t, func(gate Gate) (string, error) {
			if err := gate(click); err != nil {
				return "", err
			}
			present.Store(paused) // the person comes back: the next step waits for them
			removed.Store(true)
			return "", gate(click)
		})
		key := requesterOf(t, r)
		r.p.Requesters = func() ([]string, error) {
			if removed.Load() {
				return []string{strings.Repeat("cd", 32)}, nil
			}
			return []string{key}, nil
		}
		r.p.Presence, r.p.YieldWait = present.Load, time.Minute
		r.p.handle(context.Background(), r.wt)
		if got := r.g.report(); got["status"] != "stopped" || got["error"] != "requester_not_allowed" || got["steps"] != float64(1) {
			t.Errorf("paused=%v: %v", paused, got)
		}
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("paused=%v: the stop took %v, it waited for the person", paused, d)
		}
	}
}
