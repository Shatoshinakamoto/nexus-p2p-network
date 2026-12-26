package gateway

// climb_best.go — ADR-052 (owner choice 2026-12-07, "Build all as opt-in"): the "climb-best" ladder for agent runs.
// Each task starts on the rung with the lowest expected climbing cost for its task class, instead of always on the
// smallest rung (until-solved) or on a rung moved by a streak rule (ladder-bounce, the "yo-yo" of brainstorm 08).
//
// How (docs/brainstorm/18-private-master-audit-and-routing-studio.md section 4, scripts/capacity_model.py section 17):
//   - A run asks for it with X-P2P-Route: climb-best[:TIER,TIER...] and may name its class with X-P2P-Task-Class
//     (code | test | docs | research | tool_call; none = "any"). Engine routing must be on (GATEWAY_ENGINE_ROUTING=auto),
//     like every run ladder (run_route.go).
//   - Per (class, rung tier) the gateway keeps pass / fail counts of the test results it validated itself. The pass
//     probability of rung r is the Beta posterior mean, with the illustrative pass-11 priors (ladder_index.go) as a
//     prior worth climbBestPriorWeight observations, so a new gateway starts from the modelled values and real
//     results take over as they arrive.
//   - Expected cost of climbing from rung s: sum over r >= s of (c_r + V) x prod_{s <= j < r} (1 - p_j), with the
//     ladder's relative costs c_r and the per-attempt overhead V (indexOverhead). The start is the argmin; ties go to
//     the cheaper rung.
//   - While the task fails the run climbs like until-solved (agentClimbAfter failures in a row). A passing test result
//     ends one sub-task: the rung that solved it gets a pass, and the next sub-task starts again from the best start.
//     A rung the run climbs away from gets a fail.
//   - Not built: ADR-052 point 2 (the previous task's solving rung as a class feature) and the studio's best-start
//     column (the private master repository). ladder-bounce stays selectable (ADR-052 point 3).
//
// Inputs / trust boundaries: X-P2P-Task-Class is client input (untrusted) checked against a closed menu; outcomes are
// the gateway-validated is_error boolean of run_tests / test_matrix results (never model or node text).
// Outputs: a start rung; ordering only.
//
// Security controls:
//   - Ordering only: the rung puts its tier first and keeps every other planned node as failover, so the start choice
//     never adds or drops a node that trust, licence and origin filters decided (NIST AC-4).
//   - Closed menu for the class (CWE-20); the header is never logged or echoed (CWE-117).
//   - Bounded state: classes are a fixed menu, at most climbBestMaxTiers tiers per class, and counts are halved when
//     they pass climbBestCountCap (the ratio is kept: evict-by-decay, never clear, ADR-053; CWE-770).
//   - Numeric safety: probabilities clamped (clampProb), no division by a zero count (CWE-369, CWE-682).
//   - One class's counts can only move that class's start; a client that lies about its class only changes where its
//     own runs start (it cannot reach a tier it could not reach before).
// Dependencies: standard library only (math, sync).

import (
	"math"
	"strings"
	"sync"
)

const (
	routeClimbBest = "climb-best"
	// climbBestPriorWeight is how many observations the built-in prior is worth.
	climbBestPriorWeight = 2.0
	// climbBestCountCap halves a (class, tier) pair's counts once pass+fail reaches it.
	climbBestCountCap = 1e6
	// climbBestMaxTiers bounds the tiers remembered per class (configured tiers are far fewer).
	climbBestMaxTiers = 64
	climbBestAnyClass = "any"
)

type rungCount struct{ pass, fail float64 }

var (
	climbBestMu    sync.Mutex
	climbBestStats = map[string]map[string]*rungCount{} // class -> tier -> counts
)

// parseTaskClass validates X-P2P-Task-Class: "" = any, otherwise one word of the experience store's task menu.
func parseTaskClass(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return climbBestAnyClass, true
	}
	if !expTaskTypes[v] {
		return "", false
	}
	return v, true
}

// climbBestPosterior returns the pass probability per rung of ladder for class: the Beta posterior mean with the
// default ladder priors as the prior mean.
func climbBestPosterior(class string, ladder []string) []float64 {
	pri := defaultLadderPriors(len(ladder))
	out := make([]float64, len(ladder))
	climbBestMu.Lock()
	defer climbBestMu.Unlock()
	tiers := climbBestStats[class]
	for r, tier := range ladder {
		mean0 := indexPriorEasy*pri.Easy[r] + (1-indexPriorEasy)*pri.Hard[r]
		pass, fail := 0.0, 0.0
		if c := tiers[tier]; c != nil {
			pass, fail = c.pass, c.fail
		}
		out[r] = clampProb((climbBestPriorWeight*mean0 + pass) / (climbBestPriorWeight + pass + fail))
	}
	return out
}

// climbCostFrom is the expected cost of climbing from start: sum_{r>=start} (c_r + V) * prod_{start<=j<r} (1 - p_j).
func climbCostFrom(p, cost []float64, start int, overhead float64) float64 {
	total, reach := 0.0, 1.0
	for r := start; r < len(cost) && r < len(p); r++ {
		total += reach * (cost[r] + overhead)
		reach *= 1 - p[r]
	}
	return total
}

// bestStartRung returns the start rung with the lowest expected climbing cost (ties: the cheaper rung).
func bestStartRung(p, cost []float64, overhead float64) int {
	best, bestCost := 0, math.Inf(1)
	for s := range cost {
		if c := climbCostFrom(p, cost, s, overhead); c < bestCost-1e-12 {
			best, bestCost = s, c
		}
	}
	return best
}

// climbBestStart is the best start rung for class on ladder.
func climbBestStart(class string, ladder []string) int {
	if len(ladder) == 0 {
		return 0
	}
	return bestStartRung(climbBestPosterior(class, ladder), defaultLadderPriors(len(ladder)).Cost, indexOverhead)
}

// noteClimbBestOutcome counts one gateway-validated result for (class, tier).
func noteClimbBestOutcome(class, tier string, pass bool) {
	if class == "" || tier == "" {
		return
	}
	climbBestMu.Lock()
	defer climbBestMu.Unlock()
	tiers := climbBestStats[class]
	if tiers == nil {
		tiers = map[string]*rungCount{}
		climbBestStats[class] = tiers
	}
	c := tiers[tier]
	if c == nil {
		// SECURITY: bounded per class; a tier beyond the cap is simply not counted (CWE-770). Configured tiers are
		// far fewer, so this only matters after many renames.
		if len(tiers) >= climbBestMaxTiers {
			return
		}
		c = &rungCount{}
		tiers[tier] = c
	}
	if pass {
		c.pass++
	} else {
		c.fail++
	}
	if c.pass+c.fail >= climbBestCountCap { // evict by decay, keep the ratio (ADR-053: never clear)
		c.pass, c.fail = c.pass/2, c.fail/2
	}
}

// noteClimbBestRun applies one test result to a climb-best run. Caller holds runRoutesMu.
func (rr *runRoute) noteClimbBestRun(failed bool) (tier, dir string) {
	if failed {
		rr.fails++
		if rr.fails >= agentClimbAfter && rr.rung < len(rr.ladder)-1 {
			noteClimbBestOutcome(rr.class, rr.ladder[rr.rung], false)
			rr.rung++
			rr.fails = 0
			return rr.ladder[rr.rung], "up"
		}
		return "", ""
	}
	noteClimbBestOutcome(rr.class, rr.ladder[rr.rung], true)
	rr.fails = 0
	next := climbBestStart(rr.class, rr.ladder)
	switch {
	case next > rr.rung:
		dir = "up"
	case next < rr.rung:
		dir = "down"
	default:
		return "", ""
	}
	rr.rung = next
	return rr.ladder[next], dir
}
