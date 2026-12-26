package gateway

// batch3_eval_test.go — Deterministic offline evaluations for:
//   - D43 (queue row 22): drafting on/off x prefix affinity on/off over a 12-step agent run
//     (exercises real stickToRunNode / noteRunNode / runStepInfo / forgetRunNode).
//   - Queue row 21: per-attempt overhead V sensitivity sweep and previous-task-class signal
//     accuracy through climb_best.go (climbCostFrom / bestStartRung).

import (
	"context"
	"testing"
)

func TestBatch3EvalD43DraftingTimesPrefixAffinity(t *testing.T) {
	// Two identical online nodes inside the same tier using the real test helper.
	g, ns := affinityGateway(t, "node-a", "node-b")
	n1, n2 := ns[0], ns[1]

	// Simulate 12 agent steps whose prompt grows by 1,000 tokens per step (starting at 2,000).
	// On a warm prefix node only the 1,000-token delta is prefilled; on a cold node the full prompt is re-read.
	// Speculative drafting saves 45% of decode time when accepted (warm cache) but incurs a 15% verify penalty
	// when draft_num_predict overshoots on cold/uncached steps.
	const (
		steps          = 12
		prefillMsPer1k = 180.0
		decodeMsPlain  = 900.0
		draftFactorOn  = 0.62 // net decode speedup from accepted drafts
		draftColdTax   = 1.15 // wasted verification overhead when cold/rejected
	)
	runCell := func(prefixOn, draftOn bool) (totalMs float64, nodeChanges int) {
		g.Cfg.RunAffinity = prefixOn
		runID := "d43-run"
		defer forgetRunNode(runID)
		ctx := withRunID(context.Background(), runID)
		promptTok := 2000.0
		var prev *Node
		for s := 0; s < steps; s++ {
			// Alternate input order every step so non-sticky routing bounces between n1 and n2.
			candidates := []*Node{n1, n2}
			if s%2 == 1 {
				candidates = []*Node{n2, n1}
			}
			ordered := g.stickToRunNode(runID, candidates)
			picked := ordered[0]
			warm := prev != nil && picked.ID == prev.ID
			noteRunNode(ctx, picked, Map{"prompt_eval_duration": float64(150_000_000)})
			if changed, _ := runStepInfo(runID); changed {
				nodeChanges++
			}
			prefillTok := promptTok
			if warm {
				prefillTok = 1000.0 // delta only
			}
			decodeMs := decodeMsPlain
			if draftOn {
				if warm {
					decodeMs *= draftFactorOn
				} else {
					decodeMs *= draftColdTax
				}
			}
			totalMs += (prefillTok/1000.0)*prefillMsPer1k + decodeMs
			prev = picked
			promptTok += 1000.0
		}
		return totalMs, nodeChanges
	}

	offOff, c00 := runCell(false, false)
	offOn, c01 := runCell(false, true)
	onOff, c10 := runCell(true, false)
	onOn, c11 := runCell(true, true)

	if c10 != 0 || c11 != 0 {
		t.Fatalf("expected 0 node changes with prefix affinity on, got %d / %d", c10, c11)
	}
	if c00 == 0 || c01 == 0 {
		t.Fatalf("expected node bounces with prefix affinity off, got %d / %d", c00, c01)
	}
	if !(onOn < onOff && onOff < offOff && offOff < offOn) {
		t.Fatalf("unexpected D43 ordering: onOn=%.0f onOff=%.0f offOff=%.0f offOn=%.0f", onOn, onOff, offOff, offOn)
	}
	t.Logf("D43 12-step agent: prefix_off/draft_off=%.0fms(moves=%d) prefix_off/draft_on=%.0fms(moves=%d) prefix_on/draft_off=%.0fms(moves=%d) prefix_on/draft_on=%.0fms(moves=%d)",
		offOff, c00, offOn, c01, onOff, c10, onOn, c11)
}

func TestBatch3EvalQueueRow21OverheadAndClassSignal(t *testing.T) {
	cost := []float64{1, 4, 16, 64}
	hard := []float64{0.05, 0.15, 0.50, 0.90}
	easy := []float64{0.90, 0.95, 0.97, 0.99}

	// Verify how per-attempt overhead V shifts optimal start rung for hard tasks.
	starts := make([]int, 0, 4)
	for _, v := range []float64{0, 2, 4, 8} {
		s := bestStartRung(hard, cost, v)
		starts = append(starts, s)
		t.Logf("Q21 overhead V=%.0f -> hard_start=%d (cost=%.2f) easy_start=%d (cost=%.2f)",
			v, s, climbCostFrom(hard, cost, s, v), bestStartRung(easy, cost, v), climbCostFrom(easy, cost, bestStartRung(easy, cost, v), v))
	}
	if starts[0] > starts[3] {
		t.Fatalf("higher overhead V must never lower optimal start rung: %v", starts)
	}

	// Compare oracle previous-task class signal vs blind always-start-0 across 20 tasks (10 easy, 10 hard, V=4).
	const overhead = 4.0
	blindCost := 10*climbCostFrom(easy, cost, 0, overhead) + 10*climbCostFrom(hard, cost, 0, overhead)
	oracleCost := 10*climbCostFrom(easy, cost, bestStartRung(easy, cost, overhead), overhead) +
		10*climbCostFrom(hard, cost, bestStartRung(hard, cost, overhead), overhead)
	// 80% accurate class predictor: 2 easy misrouted as hard start, 2 hard misrouted as easy start.
	hs := bestStartRung(hard, cost, overhead)
	es := bestStartRung(easy, cost, overhead)
	noisy80Cost := 8*climbCostFrom(easy, cost, es, overhead) + 2*climbCostFrom(easy, cost, hs, overhead) +
		8*climbCostFrom(hard, cost, hs, overhead) + 2*climbCostFrom(hard, cost, es, overhead)
	if oracleCost >= blindCost {
		t.Fatalf("expected oracle class signal cheaper than blind start-0: oracle=%.2f blind=%.2f", oracleCost, blindCost)
	}
	t.Logf("Q21 20-task (V=%.0f): blind_start0=%.2f noisy_80pct=%.2f oracle=%.2f (hard_start=%d, easy_start=%d)",
		overhead, blindCost, noisy80Cost, oracleCost, hs, es)
}
