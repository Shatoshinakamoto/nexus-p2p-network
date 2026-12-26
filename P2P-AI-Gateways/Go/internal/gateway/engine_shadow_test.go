package gateway

// engine_shadow_test.go — NR-14: shadow mode never changes routing and records counts only (engine_shadow.go); the
// offline replay (engine_replay.go) checks its inputs, gives the expected direction on a fleet where NEXUS is faster
// for heavy work, and keeps the EV-1 guardrail (held-out tail, proposal only).

import (
	"bufio"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEngineShadowRoutesAsOffAndTracesCountsOnly(t *testing.T) {
	file := filepath.Join(t.TempDir(), "shadow.jsonl")
	g := &Gateway{Cfg: DefaultConfig()}
	g.Reg = NewRegistry(g.Cfg.Clusters, 30, func() float64 { return 1 })
	g.Cfg.Fabric.EngineRouting, g.Cfg.Fabric.ShadowFile = "shadow", file
	if err := g.Cfg.Fabric.validate(); err != nil {
		t.Fatal(err)
	}
	// Close the trace file before t.TempDir is removed (cleanups run last-in first-out): Windows cannot delete a
	// file that is still open.
	t.Cleanup(g.closeShadowFile)
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.Header.Set("X-P2P-Engine-Policy", "garbage") // headers are ignored in shadow mode, like off
	finals := []*Node{mk("a", "edge", "ollama"), mk("b", "edge", "nexus-native")}
	secret := "PROMPT-TEXT-" + strings.Repeat("y", 40000) // long: heavy, and must never reach the trace
	heavy := &Canon{Model: "private-model", Messages: []Map{{"role": "user", "content": secret}},
		Tools: make([]Map, 8)}
	light := &Canon{Model: "private-model", Messages: []Map{{"role": "user", "content": "hi"}}}
	for _, c := range []*Canon{heavy, light, light} {
		got, e := g.engineRoute(r, c, finals)
		if e != nil || fabNames(got) != "a,b" {
			t.Fatalf("shadow must route as off: %v %s", e, fabNames(got))
		}
	}
	s := g.shadowState()
	if s.requests != 3 || s.reorder != 1 || s.byClass[classHeavy] != 1 || s.byClass[classLight] != 2 ||
		s.pools["ollama -> nexus"] != 1 || s.pools["ollama -> ollama"] != 2 {
		t.Fatalf("counters: %+v", s)
	}
	st, err := os.Stat(file)
	// Windows has no Unix mode bits (Stat reports 0666), so the owner-only check is POSIX only.
	if err != nil || (!isWindows() && st.Mode().Perm() != 0o600) {
		t.Fatalf("trace file: %v %v", st, err)
	}
	raw, _ := os.ReadFile(file)
	// SECURITY: counts and labels only; no prompt text, model name or node name (CWE-532, CWE-359).
	for _, leak := range []string{"PROMPT-TEXT", "private-model", `"a"`, `"b"`} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("trace leaks %q", leak)
		}
	}
	// The trace is the replay's input format.
	trace, err := ParseReplayTrace(strings.NewReader(string(raw)))
	if err != nil || len(trace) != 3 || trace[0].PromptTokens < 8000 || trace[0].Tools != 8 {
		t.Fatalf("trace as replay input: %v %+v", err, trace)
	}
	g.closeShadowFile() // before setup's own check for files that are still open
	// Admin view: off answers 404; shadow answers the counters.
	e := setup(t, func(c *Config) { c.Fabric.EngineRouting = "shadow" })
	if r := e.call("GET", "/v1/admin/engine/shadow", adminKey, nil); r.status != 200 || r.json["requests"] != 0.0 {
		t.Fatalf("shadow view: %d %s", r.status, r.text)
	}
	if r := e.call("GET", "/v1/admin/engine/shadow", e.userKey(-1), nil); r.status != 403 {
		t.Fatalf("user key: %d", r.status)
	}
	off := setup(t, nil)
	if r := off.call("GET", "/v1/admin/engine/shadow", adminKey, nil); r.status != 404 {
		t.Fatalf("off: %d", r.status)
	}
}

func TestEngineShadowFileCap(t *testing.T) {
	file := filepath.Join(t.TempDir(), "shadow.jsonl")
	if err := os.WriteFile(file, make([]byte, engineShadowMaxFile-10), 0o600); err != nil {
		t.Fatal(err)
	}
	g := &Gateway{Cfg: DefaultConfig()}
	g.Cfg.Fabric.EngineRouting, g.Cfg.Fabric.ShadowFile = "shadow", file
	g.engineShadow(&Canon{}, []*Node{mk("a", "edge", "ollama")})
	s := g.shadowState()
	if s.file != nil || !strings.Contains(s.fileOff, "64 MiB") || s.requests != 1 {
		t.Fatalf("cap: %+v", s)
	}
	if st, _ := os.Stat(file); st.Size() != engineShadowMaxFile-10 {
		t.Fatal("the capped file grew")
	}
}

func TestReplayInputsAreChecked(t *testing.T) {
	for name, fleet := range map[string]string{
		"unknown field": `{"nodes":[{"name":"a","pool":"ollama","slots":1,"ollama":{"prefill_tps":1,"decode_tps":1}}],"x":1}`,
		"no nodes":      `{"nodes":[]}`,
		"bad pool":      `{"nodes":[{"name":"a","pool":"gpu","slots":1}]}`,
		"missing speed": `{"nodes":[{"name":"a","pool":"mixed","slots":1,"ollama":{"prefill_tps":1,"decode_tps":1}}]}`,
		"zero slots":    `{"nodes":[{"name":"a","pool":"ollama","slots":0,"ollama":{"prefill_tps":1,"decode_tps":1}}]}`,
		"saving":        `{"nodes":[{"name":"a","pool":"ollama","slots":1,"ollama":{"prefill_tps":1,"decode_tps":1}}],"tool_prompt_saving":0.95}`,
	} {
		if _, err := ParseReplayFleet(strings.NewReader(fleet)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, tr := range map[string]string{
		"not json":     "{",
		"negative":     `{"at_ms":1,"prompt_tokens":-1}`,
		"tools > 1024": `{"at_ms":1,"tools":2000}`,
	} {
		if _, err := ParseReplayTrace(strings.NewReader(tr)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// replayFixture: one Ollama node and one NEXUS node in the same tier. NEXUS prefill is 4x faster (long prompts), its
// decode is a little slower (short chats); requests alternate heavy and light and arrive often enough to overlap.
func replayFixture(n int) ([]ReplayRequest, *ReplayFleet) {
	fleet, _ := ParseReplayFleet(strings.NewReader(`{"nodes":[
		{"name":"ol","tier":"mid","pool":"ollama","slots":2,"ollama":{"prefill_tps":500,"decode_tps":40}},
		{"name":"nx","tier":"mid","pool":"nexus","slots":2,"nexus":{"prefill_tps":2000,"decode_tps":30}}],
		"out_tokens":64}`))
	var b strings.Builder
	for i := 0; i < n; i++ {
		if i%2 == 0 {
			fmt.Fprintf(&b, `{"at_ms":%d,"prompt_tokens":24000,"tools":8,"agent_run":true}`+"\n", i*6000)
		} else {
			fmt.Fprintf(&b, `{"at_ms":%d,"prompt_tokens":40}`+"\n", i*6000)
		}
	}
	trace, _ := ParseReplayTrace(bufio.NewReader(strings.NewReader(b.String())))
	return trace, fleet
}

func TestReplayAutoSendsHeavyToNexusAndKeepsTheGuardrail(t *testing.T) {
	trace, fleet := replayFixture(200)
	rep := RunEngineReplay(trace, fleet)
	if rep.Off.Requests != 200 || rep.Auto.HeavyOnNexus != 1 || rep.Auto.LightOnOllama != 1 {
		t.Fatalf("auto placement: %+v", rep.Auto)
	}
	if rep.Off.HeavyOnNexus >= 1 {
		t.Fatalf("off should leave some heavy work on Ollama in this fixture: %+v", rep.Off)
	}
	if rep.Auto.LatencyP95Ms >= rep.Off.LatencyP95Ms {
		t.Fatalf("auto should cut p95 latency here: off %.0f auto %.0f", rep.Off.LatencyP95Ms, rep.Auto.LatencyP95Ms)
	}
	if len(rep.Holdout) != 2 || rep.Verdict == "" {
		t.Fatalf("held-out check missing: %+v", rep)
	}
	// A proposal is only ever text for review: the gateway's thresholds are constants the replay cannot change.
	if heavyAt != 0.45 || lightAt != 0.30 {
		t.Fatal("thresholds changed")
	}
	short, f := replayFixture(10)
	if r := RunEngineReplay(short, f); r.Proposal != nil || !strings.Contains(r.Verdict, "too short") {
		t.Fatalf("short trace: %+v", r)
	}
}

// TestReplayFitBeatsLabelsWhenLabelsMislead is the P2P-AI/08 falsifier in small: two Ollama and two NEXUS nodes,
// where today's NEXUS nodes are slower than Ollama at everything (kernel-bound, as measured 2026-12-05). Routing on
// labels (auto) sends heavy work to the slow nodes; routing on measured speeds (fit) must give a lower p95.
func TestReplayFitBeatsLabelsWhenLabelsMislead(t *testing.T) {
	fleet, err := ParseReplayFleet(strings.NewReader(`{"nodes":[
		{"name":"o1","tier":"mid","pool":"ollama","slots":1,"ollama":{"prefill_tps":2000,"decode_tps":40}},
		{"name":"o2","tier":"mid","pool":"ollama","slots":1,"ollama":{"prefill_tps":2000,"decode_tps":40}},
		{"name":"n1","tier":"mid","pool":"nexus","slots":1,"nexus":{"prefill_tps":400,"decode_tps":10}},
		{"name":"n2","tier":"mid","pool":"nexus","slots":1,"nexus":{"prefill_tps":400,"decode_tps":10}}],
		"out_tokens":128}`))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := 0; i < 120; i++ {
		if i%3 == 0 {
			fmt.Fprintf(&b, `{"at_ms":%d,"prompt_tokens":16000,"tools":8,"agent_run":true}`+"\n", i*4000)
		} else {
			fmt.Fprintf(&b, `{"at_ms":%d,"prompt_tokens":200}`+"\n", i*4000)
		}
	}
	trace, _ := ParseReplayTrace(strings.NewReader(b.String()))
	rep := RunEngineReplay(trace, fleet)
	if !(rep.Fit.LatencyP95Ms < rep.Auto.LatencyP95Ms) || rep.Fit.HeavyOnNexus >= rep.Auto.HeavyOnNexus {
		t.Fatalf("fit %.0f ms (heavy on NEXUS %.2f) vs auto %.0f ms (%.2f)", rep.Fit.LatencyP95Ms, rep.Fit.HeavyOnNexus,
			rep.Auto.LatencyP95Ms, rep.Auto.HeavyOnNexus)
	}
}
