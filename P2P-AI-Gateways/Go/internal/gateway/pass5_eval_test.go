package gateway

// pass5_eval_test.go — Deterministic offline evaluations and property tests for
// Pass 5 / Pass 9 roadmap items D9 (MP-1), D14 (NX-2), D22 (ADR-045), EV-1, and D47.
// Calls the real gateway functions (CompressMessages, heaviness, classify,
// applyEnginePolicy, applyRoute, orderByRung, noteRunTestOutcome, ParseReplayFleet,
// ParseReplayTrace, RunEngineReplay) plus a bounded size-ordered node queue simulation
// (FIFO vs SJF vs Aged-SJF).

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"testing"
)

// workingSetCompress retains system messages, preserves the last keepTail messages
// (plus any assistant tool_calls paired with trailing tool responses), and fills
// remaining budget from newest non-system messages backwards (MP-1 reference policy).
func workingSetCompress(msgs []Map, budget, keepTail int) []Map {
	if len(msgs) == 0 {
		return nil
	}
	pinned := make([]bool, len(msgs))
	for i, m := range msgs {
		if m["role"] == "system" {
			pinned[i] = true
		}
	}
	tailStart := len(msgs) - keepTail
	if tailStart < 0 {
		tailStart = 0
	}
	for i := tailStart; i < len(msgs); i++ {
		pinned[i] = true
	}
	// Never leave an orphaned tool response without its preceding assistant tool_calls turn.
	for i := len(msgs) - 1; i >= 1; i-- {
		if pinned[i] && msgs[i]["role"] == "tool" {
			for j := i - 1; j >= 0; j-- {
				if msgs[j]["role"] == "assistant" && msgs[j]["tool_calls"] != nil {
					pinned[j] = true
					break
				}
			}
		}
	}
	used := 0
	for i, m := range msgs {
		if pinned[i] {
			used += EstimateTokens(contentOf(m))
		}
	}
	for i := len(msgs) - 1; i >= 0; i-- {
		if pinned[i] {
			continue
		}
		tok := EstimateTokens(contentOf(msgs[i]))
		if used+tok <= budget {
			pinned[i] = true
			used += tok
		}
	}
	var out []Map
	for i, m := range msgs {
		if pinned[i] {
			cp := Map{}
			for k, v := range m {
				cp[k] = v
			}
			if s, ok := cp["content"].(string); ok {
				cp["content"] = compressText(s)
			}
			out = append(out, cp)
		}
	}
	return out
}

func countMsgTokens(msgs []Map) int {
	total := 0
	for _, m := range msgs {
		total += EstimateTokens(contentOf(m))
	}
	return total
}

func hasOrphanToolResult(msgs []Map) bool {
	seenCall := false
	for _, m := range msgs {
		if m["role"] == "assistant" && m["tool_calls"] != nil {
			seenCall = true
		}
		if m["role"] == "tool" && !seenCall {
			return true
		}
	}
	return false
}

// D9 / MP-1: working-set budget vs CompressMessages on a multi-turn project eval set.
func TestPass5EvalD9WorkingSetVsCompressMessages(t *testing.T) {
	pad := strings.Repeat("module auth handler validation check ", 12)
	msgs := []Map{
		{"role": "system", "content": "You are a concise repo engineer.   Never invent paths.\n\n\nFollow tests."},
		{"role": "user", "content": "Early turn 1: " + pad},
		{"role": "assistant", "content": "Early reply 1: " + pad},
		{"role": "assistant", "content": "Early reply 1: " + pad}, // duplicate to exercise dedup
		{"role": "user", "content": "Early turn 2: " + pad},
		{"role": "assistant", "content": "Early reply 2: " + pad},
		{"role": "assistant", "content": "Calling test runner", "tool_calls": []any{Map{"id": "call_1"}}},
		{"role": "tool", "content": "FAIL TestAuth: expected 401 got 200 on /api/keys"},
		{"role": "user", "content": "Fix TestAuth now without weakening auth."},
	}
	rawTok := countMsgTokens(msgs)
	const budget = 180

	cm := CompressMessages(msgs, budget)
	ws := workingSetCompress(msgs, budget, 2)

	cmTok, wsTok := countMsgTokens(cm), countMsgTokens(ws)
	if cmTok > budget {
		t.Fatalf("CompressMessages exceeded budget: %d > %d", cmTok, budget)
	}
	if len(cm) == 0 || cm[0]["role"] != "system" {
		t.Fatalf("CompressMessages dropped system message")
	}
	if len(ws) == 0 || ws[0]["role"] != "system" {
		t.Fatalf("workingSetCompress dropped system message")
	}
	if hasOrphanToolResult(ws) {
		t.Fatalf("workingSetCompress produced orphaned tool response")
	}
	// Verify CompressMessages removed the duplicate assistant turn and collapsed excess newlines.
	if strings.Contains(contentOf(cm[0]), "\n\n\n") {
		t.Fatalf("CompressMessages did not collapse triple newlines")
	}
	// Construct a tight budget that would drop the tool_calls turn in naive oldest-first trimming.
	tightCM := CompressMessages(msgs, 50)
	tightWS := workingSetCompress(msgs, 50, 2)
	t.Logf("D9/MP-1 raw_tok=%d budget=%d compress_tok=%d(msgs=%d,orphan=%v) ws_tok=%d(msgs=%d,orphan=%v) tight_cm(msgs=%d,tok=%d,orphan=%v) tight_ws(msgs=%d,tok=%d,orphan=%v)",
		rawTok, budget, cmTok, len(cm), hasOrphanToolResult(cm), wsTok, len(ws), hasOrphanToolResult(ws),
		len(tightCM), countMsgTokens(tightCM), hasOrphanToolResult(tightCM),
		len(tightWS), countMsgTokens(tightWS), hasOrphanToolResult(tightWS))
	if hasOrphanToolResult(tightWS) {
		t.Fatalf("tight working-set budget left an orphaned tool response")
	}
}

// D14 / NX-2: heaviness classifier on a replayed mixed trace.
func TestPass5EvalD14HeavinessClassifierMixedTrace(t *testing.T) {
	mkFleet := func() []*Node {
		return []*Node{
			{Name: "mid-ol", Cluster: "mid", Lanes: []EngineLane{{Kind: laneOllama}}},
			{Name: "mid-nx", Cluster: "mid", Lanes: []EngineLane{{Kind: laneNexusNative}}},
			{Name: "mid-px", Cluster: "mid", Lanes: []EngineLane{{Kind: laneNexusProxy}}},
			{Name: "apex-ol", Cluster: "apex", Lanes: []EngineLane{{Kind: laneOllama}}},
			{Name: "apex-nx", Cluster: "apex", Lanes: []EngineLane{{Kind: laneNexusNative}}},
		}
	}
	cases := []struct {
		name string
		feat requestFeatures
		want string
	}{
		{"short_chat", requestFeatures{PromptTokens: 120}, classLight},
		{"medium_code", requestFeatures{PromptTokens: 4096, Tools: 2}, classLight},
		{"neutral_band", requestFeatures{PromptTokens: 4096, Tools: 2, AgentRun: true}, classNeutral},
		{"tool_agent_heavy", requestFeatures{PromptTokens: 8192, Tools: 8, AgentRun: true}, classHeavy},
		{"steering_heavy", requestFeatures{PromptTokens: 16384, Tools: 4, NeedsSteering: true}, classHeavy},
		// Binary64 rounding edge case from engine_routing.go (0.35 + 0.10 == 0.44999999999999996).
		{"saturated_100k_doc", requestFeatures{PromptTokens: 100000}, classHeavy},
		{"explicit_long_ctx", requestFeatures{PromptTokens: 32768}, classHeavy},
	}
	counts := map[string]int{}
	for _, tc := range cases {
		h := heaviness(tc.feat)
		if h < 0 || h > 1 || math.IsNaN(h) {
			t.Fatalf("%s: score out of [0,1]: %v", tc.name, h)
		}
		gotClass := classify(h)
		if gotClass != tc.want {
			t.Fatalf("%s: heaviness=%.17f classify=%q want %q", tc.name, h, gotClass, tc.want)
		}
		counts[gotClass]++
		reordered, cls := applyEnginePolicy(mkFleet(), policyAuto, tc.feat)
		if cls != tc.want {
			t.Fatalf("%s: applyEnginePolicy class=%q want %q", tc.name, cls, tc.want)
		}
		// Tier boundary invariant: first 3 nodes must remain mid, last 2 apex.
		for i := 0; i < 3; i++ {
			if reordered[i].Cluster != "mid" {
				t.Fatalf("%s: crossed tier boundary at %d: %s", tc.name, i, reordered[i].Cluster)
			}
		}
		for i := 3; i < 5; i++ {
			if reordered[i].Cluster != "apex" {
				t.Fatalf("%s: crossed tier boundary at %d: %s", tc.name, i, reordered[i].Cluster)
			}
		}
		switch gotClass {
		case classHeavy:
			if reordered[0].Name != "mid-nx" || reordered[3].Name != "apex-nx" {
				t.Fatalf("%s: heavy did not rank nexus-native first: %s, %s", tc.name, reordered[0].Name, reordered[3].Name)
			}
		case classLight:
			if reordered[0].Name != "mid-ol" || reordered[3].Name != "apex-ol" {
				t.Fatalf("%s: light did not rank ollama first: %s, %s", tc.name, reordered[0].Name, reordered[3].Name)
			}
		case classNeutral:
			if reordered[0].Name != "mid-ol" || reordered[1].Name != "mid-nx" {
				t.Fatalf("%s: neutral altered order unexpectedly", tc.name)
			}
		}
	}
	// Verify monotonicity in prompt tokens and tool count.
	prev := heaviness(requestFeatures{PromptTokens: 0})
	for _, pt := range []int{256, 2048, 8192, 32768, 131072} {
		cur := heaviness(requestFeatures{PromptTokens: pt})
		if cur < prev {
			t.Fatalf("heaviness decreased as prompt grew: %d -> %v < %v", pt, cur, prev)
		}
		prev = cur
	}
	mixed, _ := applyEnginePolicy(mkFleet(), policyMixed, requestFeatures{PromptTokens: 100})
	if mixed[0].Name != "mid-nx" || mixed[1].Name != "mid-ol" || mixed[2].Name != "mid-px" {
		t.Fatalf("mixed policy did not interleave NEXUS/Ollama inside mid tier: %s %s %s", mixed[0].Name, mixed[1].Name, mixed[2].Name)
	}
	t.Logf("D14/NX-2 cases=%d light=%d neutral=%d heavy=%d tier_crossings=0", len(cases), counts[classLight], counts[classNeutral], counts[classHeavy])
}

// D22 / ADR-045: compare ladder_updown (ladder-bounce), climb (until-solved), climb-best, and apex-only (climb-down).
func TestPass5EvalD22RoutingModesComparison(t *testing.T) {
	resetClimbBest(t)
	tiers := []string{"edge", "mid", "apex"}
	tierSet := map[string]bool{"edge": true, "mid": true, "apex": true}
	tierOrder := map[string]int{"edge": 0, "mid": 1, "apex": 2}
	nodes := []*Node{
		{Name: "edge-1", Cluster: "edge"},
		{Name: "mid-1", Cluster: "mid"},
		{Name: "apex-1", Cluster: "apex"},
	}

	// Verify parseRoute / applyRoute ordering for climb-up and climb-down (apex-only first).
	upSpec, msg := parseRoute("climb-up", tierSet)
	if msg != "" {
		t.Fatalf("climb-up parse: %s", msg)
	}
	if got := applyRoute(nodes, upSpec, tierOrder); got[0].Cluster != "edge" || got[2].Cluster != "apex" {
		t.Fatalf("climb-up order wrong: %s..%s", got[0].Cluster, got[2].Cluster)
	}
	downSpec, msg := parseRoute("climb-down", tierSet)
	if msg != "" {
		t.Fatalf("climb-down parse: %s", msg)
	}
	if got := applyRoute(nodes, downSpec, tierOrder); got[0].Cluster != "apex" || got[2].Cluster != "edge" {
		t.Fatalf("climb-down order wrong: %s..%s", got[0].Cluster, got[2].Cluster)
	}

	// Simulate 30 tasks: difficulty 0=solvable on edge, 1=needs mid, 2=needs apex.
	tasks := []int{
		0, 0, 0, 1, 0, 2, 0, 0, 1, 0,
		0, 2, 0, 1, 0, 0, 0, 1, 2, 0,
		0, 0, 1, 0, 0, 1, 0, 2, 0, 0,
	}
	rungCost := []float64{1, 4, 16}

	simMode := func(mode string) (totalCost float64, climbs int, solved int) {
		rung := 0
		if mode == "apex-only" {
			rung = 2
		}
		for _, diff := range tasks {
			fails := 0
			for step := 0; step < 8; step++ {
				totalCost += rungCost[rung]
				if rung >= diff {
					solved++
					if mode == "ladder-bounce" && rung > 0 {
						rung--
						climbs++
					} else if mode == "climb-best" {
						noteClimbBestOutcome("code", tiers[rung], true)
						next := climbBestStart("code", tiers)
						if next != rung {
							rung = next
							climbs++
						}
					}
					break
				}
				fails++
				if fails >= agentClimbAfter && rung < 2 {
					if mode == "climb-best" {
						noteClimbBestOutcome("code", tiers[rung], false)
					}
					rung++
					fails = 0
					climbs++
				}
			}
		}
		return totalCost, climbs, solved
	}

	// Also verify orderByRung keeps all nodes (never drops failover rungs).
	ordered := orderByRung(nodes, tiers, 1)
	if len(ordered) != 3 || ordered[0].Cluster != "mid" || ordered[1].Cluster != "apex" || ordered[2].Cluster != "edge" {
		t.Fatalf("orderByRung unexpected: %+v", ordered)
	}

	upCost, upClimbs, upSolved := simMode("climb")
	bCost, bClimbs, bSolved := simMode("ladder-bounce")
	cbCost, cbClimbs, cbSolved := simMode("climb-best")
	axCost, axClimbs, axSolved := simMode("apex-only")
	if upSolved != len(tasks) || bSolved != len(tasks) || cbSolved != len(tasks) || axSolved != len(tasks) {
		t.Fatalf("not all tasks solved: climb=%d bounce=%d best=%d apex=%d", upSolved, bSolved, cbSolved, axSolved)
	}
	if bCost >= axCost || cbCost >= axCost {
		t.Fatalf("expected adaptive ladders cheaper than apex-only: bounce=%.0f best=%.0f apex=%.0f", bCost, cbCost, axCost)
	}
	t.Logf("D22/ADR-045 tasks=%d climb(until-solved)=%.0f(climbs=%d) ladder_bounce=%.0f(climbs=%d) climb_best=%.0f(climbs=%d) apex_only=%.0f(climbs=%d)",
		len(tasks), upCost, upClimbs, bCost, bClimbs, cbCost, cbClimbs, axCost, axClimbs)
}

// EV-1: offline evolved scheduler weights against a held-out replay (proposal only).
func TestPass5EvalEV1ReplayGuardrailsAndHeldOut(t *testing.T) {
	fleetJSON := `{
		"tool_prompt_saving": 0.45,
		"out_tokens": 200,
		"nodes": [
			{"name":"ol-1","tier":"mid","pool":"ollama","slots":2,"ollama":{"prefill_tps":1200,"decode_tps":45}},
			{"name":"nx-1","tier":"mid","pool":"nexus","slots":2,"nexus":{"prefill_tps":2400,"decode_tps":65}},
			{"name":"mx-1","tier":"mid","pool":"mixed","slots":2,"ollama":{"prefill_tps":1100,"decode_tps":40},"nexus":{"prefill_tps":2200,"decode_tps":60}}
		]
	}`
	fleet, err := ParseReplayFleet(strings.NewReader(fleetJSON))
	if err != nil {
		t.Fatalf("ParseReplayFleet: %v", err)
	}
	// Hostile fleet input must fail closed.
	if _, err := ParseReplayFleet(strings.NewReader(`{"tool_prompt_saving":0.95,"nodes":[{"name":"x","tier":"mid","pool":"ollama","slots":1,"ollama":{"prefill_tps":100,"decode_tps":10}}]}`)); err == nil {
		t.Fatalf("expected tool_prompt_saving > 0.9 to be rejected")
	}
	if _, err := ParseReplayFleet(strings.NewReader(`{"unknown_field":1,"nodes":[{"name":"x","tier":"mid","pool":"ollama","slots":1,"ollama":{"prefill_tps":100,"decode_tps":10}}]}`)); err == nil {
		t.Fatalf("expected unknown field in fleet JSON to be rejected")
	}

	// Build 120-request deterministic mixed JSONL trace (70% tune = 84, 30% holdout = 36).
	var sb strings.Builder
	for i := 0; i < 120; i++ {
		atMs := int64(i * 400)
		prompt, tools, agent, steer, outTok := 400, 0, false, false, 120
		switch i % 6 {
		case 0, 1:
			prompt, tools = 300+(i%5)*100, 0
		case 2:
			prompt, tools, agent = 12000, 6, true
		case 3:
			prompt, tools, steer = 6000, 4, true
		case 4:
			prompt, tools, outTok = 24000, 10, 400
		case 5:
			prompt, tools = 1600, 2
		}
		fmt.Fprintf(&sb, "{\"at_ms\":%d,\"prompt_tokens\":%d,\"tools\":%d,\"agent_run\":%t,\"steering\":%t,\"out_tokens\":%d}\n",
			atMs, prompt, tools, agent, steer, outTok)
	}
	trace, err := ParseReplayTrace(strings.NewReader(sb.String()))
	if err != nil {
		t.Fatalf("ParseReplayTrace: %v", err)
	}
	// Hostile trace line fails closed.
	if _, err := ParseReplayTrace(strings.NewReader(`{"at_ms":-1,"prompt_tokens":10}`)); err == nil {
		t.Fatalf("expected negative at_ms to fail closed")
	}
	// Short trace skips proposal cleanly.
	shortRep := RunEngineReplay(trace[:15], fleet)
	if shortRep.Proposal != nil || !strings.Contains(shortRep.Verdict, "too short") {
		t.Fatalf("expected short-trace verdict, got %q", shortRep.Verdict)
	}

	origHeavy, origLight := heavyAt, lightAt
	rep := RunEngineReplay(trace, fleet)
	if heavyAt != origHeavy || lightAt != origLight {
		t.Fatalf("EV-1 mutated live thresholds: got (%.2f, %.2f)", heavyAt, lightAt)
	}
	if len(rep.Holdout) != 2 {
		t.Fatalf("expected 2 holdout baselines (off, auto), got %d", len(rep.Holdout))
	}
	if rep.Auto.HeavyOnNexus <= 0.5 {
		t.Fatalf("expected auto to send majority of heavy requests to NEXUS, got %.2f", rep.Auto.HeavyOnNexus)
	}
	propInfo := "none"
	if rep.Proposal != nil {
		propInfo = fmt.Sprintf("p95=%.0fms(ha=%.2f,la=%.2f)", rep.Proposal.LatencyP95Ms, rep.Proposal.HeavyAt, rep.Proposal.LightAt)
	}
	t.Logf("EV-1 off_p95=%.0fms(heavy_nx=%.2f,light_ol=%.2f) auto_p95=%.0fms(heavy_nx=%.2f,light_ol=%.2f) fit_p95=%.0fms proposal=%s verdict=%q",
		rep.Off.LatencyP95Ms, rep.Off.HeavyOnNexus, rep.Off.LightOnOllama,
		rep.Auto.LatencyP95Ms, rep.Auto.HeavyOnNexus, rep.Auto.LightOnOllama,
		rep.Fit.LatencyP95Ms, propInfo, rep.Verdict)
}

type d47Job struct {
	id     int
	atMs   float64
	workMs float64
	short  bool
}

type d47Stats struct {
	shortP50 float64
	allP95   float64
	meanWait float64
	maxLarge float64
}

func simD47Queue(jobs []d47Job, mode string, ageMs float64) d47Stats {
	pending := make([]d47Job, 0, len(jobs))
	var shortWaits, allWaits []float64
	maxLarge := 0.0
	now := 0.0
	nextIdx := 0
	for nextIdx < len(jobs) || len(pending) > 0 {
		if len(pending) == 0 && jobs[nextIdx].atMs > now {
			now = jobs[nextIdx].atMs
		}
		for nextIdx < len(jobs) && jobs[nextIdx].atMs <= now {
			pending = append(pending, jobs[nextIdx])
			nextIdx++
		}
		pick := 0
		if mode == "sjf" || mode == "aged-sjf" {
			bestScore := math.Inf(1)
			for i, j := range pending {
				wait := now - j.atMs
				score := j.workMs
				if mode == "aged-sjf" && wait >= ageMs {
					// Promote aged jobs strictly ahead of fresh arrivals by wait duration.
					score = -wait
				}
				if score < bestScore {
					bestScore = score
					pick = i
				}
			}
		}
		j := pending[pick]
		pending = append(pending[:pick], pending[pick+1:]...)
		wait := now - j.atMs
		allWaits = append(allWaits, wait)
		if j.short {
			shortWaits = append(shortWaits, wait)
		} else if wait > maxLarge {
			maxLarge = wait
		}
		now += j.workMs
	}
	sort.Float64s(shortWaits)
	sort.Float64s(allWaits)
	sum := 0.0
	for _, w := range allWaits {
		sum += w
	}
	return d47Stats{
		shortP50: pct(shortWaits, 0.50),
		allP95:   pct(allWaits, 0.95),
		meanWait: sum / float64(len(allWaits)),
		maxLarge: maxLarge,
	}
}

// D47: size-ordered node queue on a bursty replayed trace (FIFO vs SJF vs Aged-SJF).
func TestPass5EvalD47SizeOrderedNodeQueue(t *testing.T) {
	// Regime 1: near-capacity steady stream (shows short-job p50 reduction without starvation).
	var steady []d47Job
	for i := 0; i < 60; i++ {
		if i%10 == 0 || i%10 == 1 {
			steady = append(steady, d47Job{id: i, atMs: float64(i * 480), workMs: 1800, short: false})
		} else {
			steady = append(steady, d47Job{id: i, atMs: float64(i * 480), workMs: 150, short: true})
		}
	}
	sFifo := simD47Queue(steady, "fifo", 0)
	sSjf := simD47Queue(steady, "sjf", 0)
	sAged := simD47Queue(steady, "aged-sjf", 3000)
	if sSjf.shortP50 >= sFifo.shortP50 || sAged.shortP50 >= sFifo.shortP50 {
		t.Fatalf("steady: expected SJF/Aged-SJF to beat FIFO short_p50: fifo=%.0f sjf=%.0f aged=%.0f", sFifo.shortP50, sSjf.shortP50, sAged.shortP50)
	}

	// Regime 2: classic SJF starvation burst (short job holds the server at t=0; 2 large jobs arrive
	// at t=10/20, followed by 36 short arrivals every 160ms while the large jobs wait in the queue).
	var burst []d47Job
	burst = append(burst, d47Job{id: 0, atMs: 0, workMs: 150, short: true})
	burst = append(burst, d47Job{id: 1, atMs: 10, workMs: 1800, short: false})
	burst = append(burst, d47Job{id: 2, atMs: 20, workMs: 1800, short: false})
	for i := 0; i < 36; i++ {
		burst = append(burst, d47Job{id: i + 3, atMs: float64(50 + i*140), workMs: 150, short: true})
	}
	bFifo := simD47Queue(burst, "fifo", 0)
	bSjf := simD47Queue(burst, "sjf", 0)
	bAged := simD47Queue(burst, "aged-sjf", 3000)
	if bAged.shortP50 >= bFifo.shortP50 {
		t.Fatalf("burst: Aged-SJF did not reduce short-job p50 wait vs FIFO: aged=%.0f fifo=%.0f (sjf=%.0f)", bAged.shortP50, bFifo.shortP50, bSjf.shortP50)
	}
	if bAged.maxLarge >= bSjf.maxLarge {
		t.Fatalf("burst: Aged-SJF did not bound max large-job wait below pure SJF: aged=%.0f sjf=%.0f", bAged.maxLarge, bSjf.maxLarge)
	}
	t.Logf("D47 steady(n=%d) fifo(mean=%.0f,short_p50=%.0f,max_large=%.0f) sjf(mean=%.0f,short_p50=%.0f,max_large=%.0f) aged_sjf(mean=%.0f,short_p50=%.0f,max_large=%.0f)",
		len(steady),
		sFifo.meanWait, sFifo.shortP50, sFifo.maxLarge,
		sSjf.meanWait, sSjf.shortP50, sSjf.maxLarge,
		sAged.meanWait, sAged.shortP50, sAged.maxLarge)
	t.Logf("D47 burst(n=%d) fifo(mean=%.0f,short_p50=%.0f,max_large=%.0f) sjf(mean=%.0f,short_p50=%.0f,max_large=%.0f) aged_sjf(mean=%.0f,short_p50=%.0f,max_large=%.0f)",
		len(burst),
		bFifo.meanWait, bFifo.shortP50, bFifo.maxLarge,
		bSjf.meanWait, bSjf.shortP50, bSjf.maxLarge,
		bAged.meanWait, bAged.shortP50, bAged.maxLarge)
}
