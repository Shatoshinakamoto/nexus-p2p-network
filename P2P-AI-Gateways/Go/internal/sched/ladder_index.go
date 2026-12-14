package sched

// ladder_index.go — (moved from package gateway by ADR-051 R-3, 2026-12-12; no behaviour change) P11-4: "until-solved-index", a cost-aware escalation rule for agent-run ladders (run_route.go).
//
// Problem: until-solved climbs one rung after a fixed agentClimbAfter (2) failing test results. The brainstorm pass 11
// model (arena-nexus-engine P2P-AI/09-agent-locality-exact-decoding-escalation-and-credit.md, tools/runtime_levers.py
// ladder_compare) shows that rule costs 15-79 % more than the optimum found by dynamic programming, while a myopic
// Bayesian cost-per-success index stays within about 1 % of it.
//
// How: each task is either "easy" or "hard" (unknown). Every rung r has a relative cost c_r and a pass probability
// for each class (pe_r, ph_r). After the run's failed test results on each rung, Bayes' rule gives
// q = P(easy | failures), the predictive pass probability on rung r is p_r = q*pe_r + (1-q)*ph_r, and the run moves
// to the rung with the lowest (c_r + V) / p_r, where V is the fixed overhead of one attempt (routing, prompt prefill,
// the test run). A passing test result ends one sub-task: the failure counts reset and the next attempt starts again
// from the prior, which is usually the cheapest rung (so it also bounces down, like ladder-bounce).
//
// Priors: the built-in values are the illustrative ones from the pass-11 model (4^r costs; easy 0.90..0.99, hard
// 0.05..0.90 over 4 rungs, interpolated for other ladder lengths). They are NOT fitted to real route records yet
// (P11-4 test plan), so the mode is opt-in per run and the default until-solved behaviour is unchanged.
//
// Security controls:
//   - Pure function of gateway-held counters (failed test results read from the validated is_error boolean, never
//     model or node text: CWE-345). Ordering only, like every ladder: no node is ever added or dropped (NIST AC-4).
//   - Numeric safety: log-space likelihoods, counts clamped to MaxIndexFails, probabilities clamped to [1e-6, 1-1e-6],
//     so no division by zero, NaN or underflow decides a route (CWE-369, CWE-682).
//   - Bounded state: one small slice per routed run, stored in the bounded runRoutes map (CWE-770).
// Dependencies: standard library only (math).

import "math"

const (
	RouteUntilSolvedIndex = "until-solved-index"

	// IndexOverhead is V, the fixed cost of one attempt in units of the smallest rung's attempt (pass 11 used V=4:
	// a re-prefill plus a test run is several small-model answers).
	IndexOverhead = 4.0
	// IndexPriorEasy is the prior share of easy tasks.
	IndexPriorEasy = 0.5
	// MaxIndexFails caps the per-rung failure count used by the posterior (the run's own step budget ends it earlier).
	MaxIndexFails = 64
)

// indexBase holds the 4-rung illustrative priors (pass 11, runtime_levers.py COSTS / P_EASY / P_HARD).
var (
	indexBaseCost = []float64{1, 4, 16, 64}
	indexBaseEasy = []float64{0.90, 0.95, 0.97, 0.99}
	indexBaseHard = []float64{0.05, 0.15, 0.50, 0.90}
)

// LadderPriors are the per-rung cost and pass probabilities of one ladder.
type LadderPriors struct {
	Cost, Easy, Hard []float64
}

// DefaultLadderPriors returns priors for a ladder of n rungs (1..maxRouteSteps): the 4-rung tables resampled by
// linear interpolation over the rung position, with cost interpolated in log space (it is geometric).
func DefaultLadderPriors(n int) LadderPriors {
	p := LadderPriors{Cost: make([]float64, n), Easy: make([]float64, n), Hard: make([]float64, n)}
	for i := 0; i < n; i++ {
		x := 0.0
		if n > 1 {
			x = float64(i) * float64(len(indexBaseCost)-1) / float64(n-1)
		}
		p.Cost[i] = math.Exp(interp(logs(indexBaseCost), x))
		p.Easy[i] = interp(indexBaseEasy, x)
		p.Hard[i] = interp(indexBaseHard, x)
	}
	return p
}

// interp reads table at fractional position x in [0, len-1].
func interp(table []float64, x float64) float64 {
	lo := int(math.Floor(x))
	if lo >= len(table)-1 {
		return table[len(table)-1]
	}
	f := x - float64(lo)
	return table[lo]*(1-f) + table[lo+1]*f
}

func logs(v []float64) []float64 {
	out := make([]float64, len(v))
	for i, x := range v {
		out[i] = math.Log(x)
	}
	return out
}

// ClampProb keeps a probability strictly inside (0, 1) so logs and divisions stay finite (CWE-369).
func ClampProb(p float64) float64 {
	return math.Min(1-1e-6, math.Max(1e-6, p))
}

// PosteriorEasy returns P(easy | fails[r] failures on each rung r), computed in log space.
func PosteriorEasy(p LadderPriors, fails []int) float64 {
	le, lh := math.Log(IndexPriorEasy), math.Log(1-IndexPriorEasy)
	for r, f := range fails {
		if r >= len(p.Easy) {
			break
		}
		k := float64(min(max(f, 0), MaxIndexFails))
		le += k * math.Log(1-ClampProb(p.Easy[r]))
		lh += k * math.Log(1-ClampProb(p.Hard[r]))
	}
	// q = 1 / (1 + exp(lh - le)), stable for large differences.
	d := lh - le
	if d > 700 {
		return 0
	}
	return 1 / (1 + math.Exp(d))
}

// IndexRung returns the rung with the lowest expected cost per success, (c_r + V) / p_r, given the failures so far.
// Ties go to the lower (cheaper) rung.
func IndexRung(p LadderPriors, fails []int) int {
	q := PosteriorEasy(p, fails)
	best, bestScore := 0, math.Inf(1)
	for r := range p.Cost {
		pr := ClampProb(q*p.Easy[r] + (1-q)*p.Hard[r])
		if s := (p.Cost[r] + IndexOverhead) / pr; s < bestScore-1e-12 {
			best, bestScore = r, s
		}
	}
	return best
}
