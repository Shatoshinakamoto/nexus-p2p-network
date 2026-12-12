package gateway

// ladder_index_test.go — P11-4 tests: the index rule's decisions, numeric safety with hostile counts, the route
// header, and a seeded simulation showing lower expected cost than the fixed two-failure rule under the same priors.

import (
	"math"
	"math/rand"
	"net/http/httptest"
	"testing"
)

func TestIndexRungClimbsOnFailuresAndStartsCheap(t *testing.T) {
	p := defaultLadderPriors(4)
	if got := indexRung(p, []int{0, 0, 0, 0}); got != 0 {
		t.Fatalf("fresh task should start on the cheapest rung, got %d", got)
	}
	// Walk the policy through consecutive failures: it must never go down while failing, and must settle on the rung
	// that is cheapest per success for a task known to be hard, argmin (c_r + V) / ph_r (rung 2 with these priors:
	// 20/0.5 = 40 beats 68/0.9 = 75.6), not blindly on the top rung.
	want, best := 0, math.Inf(1)
	for r := range p.Cost {
		if s := (p.Cost[r] + indexOverhead) / p.Hard[r]; s < best {
			want, best = r, s
		}
	}
	fails, rung, path := make([]int, 4), 0, []int{0}
	for i := 0; i < 20; i++ {
		fails[rung]++
		next := indexRung(p, fails)
		if next < rung {
			t.Fatalf("index went down after a failure: %v", path)
		}
		rung = next
		path = append(path, rung)
	}
	if rung != want {
		t.Fatalf("settled on rung %d, want %d (cheapest per success when hard): %v", rung, want, path)
	}
	t.Logf("climb path on repeated failures: %v", path)
}

func TestDefaultLadderPriorsShapes(t *testing.T) {
	for n := 1; n <= maxRouteSteps; n++ {
		p := defaultLadderPriors(n)
		for i := 0; i < n; i++ {
			if !(p.Cost[i] >= 1 && p.Cost[i] <= 64) || p.Easy[i] < p.Hard[i] || p.Easy[i] > 1 || p.Hard[i] <= 0 {
				t.Fatalf("n=%d rung %d: cost %v easy %v hard %v", n, i, p.Cost[i], p.Easy[i], p.Hard[i])
			}
			if i > 0 && (p.Cost[i] <= p.Cost[i-1] || p.Hard[i] < p.Hard[i-1]) {
				t.Fatalf("n=%d not increasing at %d", n, i)
			}
		}
	}
	if p := defaultLadderPriors(4); math.Abs(p.Cost[3]-64) > 1e-9 || p.Hard[2] != 0.5 {
		t.Fatalf("4-rung priors must equal the pass-11 tables: %+v", p)
	}
}

func TestIndexHostileCounts(t *testing.T) {
	p := defaultLadderPriors(3)
	for _, f := range [][]int{{1 << 30, 1 << 30, 1 << 30}, {-5, -1, 0}, {0}, nil, {0, 0, 0, 9, 9}} {
		q := posteriorEasy(p, f)
		if math.IsNaN(q) || q < 0 || q > 1 {
			t.Fatalf("posterior %v for %v", q, f)
		}
		if r := indexRung(p, f); r < 0 || r > 2 {
			t.Fatalf("rung %d for %v", r, f)
		}
	}
}

// simulateLadder returns the mean cost per solved task for a policy over n tasks drawn from the priors.
func simulateLadder(p ladderPriors, n int, seed int64, choose func(fails []int, rung int) int) float64 {
	rng := rand.New(rand.NewSource(seed))
	total := 0.0
	for i := 0; i < n; i++ {
		easy := rng.Float64() < indexPriorEasy
		fails, rung := make([]int, len(p.Cost)), choose(make([]int, len(p.Cost)), 0)
		for a := 0; a < 2000; a++ {
			total += p.Cost[rung] + indexOverhead
			pass := p.Hard[rung]
			if easy {
				pass = p.Easy[rung]
			}
			if rng.Float64() < pass {
				break
			}
			fails[rung]++
			rung = choose(fails, rung)
		}
	}
	return total / float64(n)
}

func TestIndexBeatsFixedTwoFailureRule(t *testing.T) {
	p := defaultLadderPriors(4)
	index := func(f []int, _ int) int { return indexRung(p, f) }
	fixed := func(f []int, rung int) int { // until-solved: climb after agentClimbAfter failures on the rung
		if f[rung] >= agentClimbAfter && rung < len(f)-1 {
			return rung + 1
		}
		return rung
	}
	ci, cf := simulateLadder(p, 40000, 7, index), simulateLadder(p, 40000, 7, fixed)
	t.Logf("mean cost per solved task: index %.2f, fixed m=%d %.2f (%.0f %% more)", ci, agentClimbAfter, cf, 100*(cf/ci-1))
	if ci >= cf {
		t.Fatalf("index %.2f not below fixed %.2f", ci, cf)
	}
}

func TestUntilSolvedIndexRoute(t *testing.T) {
	tiers := []string{"edge", "mid", "apex"}
	if _, ladder, bounce, msg := parseRunRoute("until-solved-index:mid,apex", tiers); msg != "" || len(ladder) != 2 || bounce {
		t.Fatalf("parse: %v %v %q", ladder, bounce, msg)
	}
	for _, bad := range []string{"until-solved-index:", "until-solved-index:moon", "until-solved-index:mid,mid"} {
		if _, _, _, msg := parseRunRoute(bad, tiers); msg == "" {
			t.Fatalf("%q accepted", bad)
		}
	}
	// End to end through the run-route state: failures climb, a pass comes back down.
	g := &Gateway{Cfg: Config{}, Reg: &Registry{Clusters: []Cluster{{Name: "edge"}, {Name: "mid"}, {Name: "apex"}}}}
	g.Cfg.Fabric.EngineRouting = "auto"
	req := httptest.NewRequest("POST", "/v1/agent/runs", nil)
	req.Header.Set("X-P2P-Route", "until-solved-index")
	const id = "run-index-1"
	defer forgetRunRoute(id)
	if e := g.rememberRunRoute(id, req); e != nil {
		t.Fatalf("remember: %v", e)
	}
	if rr := runRouteOf(id); rr == nil || rr.index == nil || rr.rung != 0 {
		t.Fatalf("start state: %+v", rr)
	}
	if tier, dir := noteRunTestOutcome(id, "read_file", true); dir != "" || tier != "" {
		t.Fatal("non-test tools must not move the rung")
	}
	climbed := false
	for i := 0; i < 12 && !climbed; i++ {
		_, dir := noteRunTestOutcome(id, "run_tests", true)
		climbed = dir == "up"
	}
	if !climbed {
		t.Fatal("repeated test failures never climbed")
	}
	if _, dir := noteRunTestOutcome(id, "test_matrix", false); dir != "down" {
		t.Fatalf("a pass should restart from the cheapest rung, got %q", dir)
	}
	if rr := runRouteOf(id); rr.rung != 0 || rr.rungFails[1]+rr.rungFails[0] != 0 {
		t.Fatalf("after pass: %+v", rr)
	}
}
