package gateway

// Tests of Autopilot missions (slice X4, ADR-022): config policy, acceptance parsing, the
// switches, and the engine against a fake sandbox node with the agent run replaced by a stub.

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAutopilotConfigNeedsPolicies(t *testing.T) {
	for _, mod := range []func(*Config){
		func(c *Config) { c.AgentRuns, c.WorkspaceTools, c.WorkspaceSync, c.Exec = false, true, true, "all" },
		func(c *Config) { c.AgentRuns, c.WorkspaceTools, c.WorkspaceSync, c.Exec = true, false, false, "all" },
		func(c *Config) { c.AgentRuns, c.WorkspaceTools, c.WorkspaceSync, c.Exec = true, true, true, "off" },
	} {
		cfg := DefaultConfig()
		cfg.AdminKey, cfg.EnrollToken, cfg.SigningKey = adminKey, enroll, signKey
		cfg.Autopilot = true
		mod(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Fatal("Autopilot accepted without agent runs, workspace tools and exec")
		}
	}
}

func TestAutopilotOffByDefault(t *testing.T) {
	e := missionEnv(t, nil) // Auto Improve on, Autopilot off
	owner, _ := projectKey(t, e)
	pid := newProject(t, e, owner, "P")
	r := mustStatus(t, e.call("GET", "/v1/experimental", owner, nil), 200, "overview")
	if r.json["autopilot"].(Map)["available"] != false {
		t.Fatalf("autopilot must be unavailable: %s", r.text)
	}
	mustStatus(t, e.call("PUT", "/v1/projects/"+pid+"/experimental", owner, Map{"autopilot": true}), 400, "toggle")
	mustStatus(t, e.call("POST", "/v1/missions", owner, Map{"project_id": pid, "kind": "autopilot", "goal": "finish it", "model": "m",
		"acceptance": []any{Map{"id": "t", "kind": "tests", "framework": "go"}}}), 400, "create")
	// Auto Improve refuses acceptance checks: they belong to Autopilot only.
	mustStatus(t, e.call("PUT", "/v1/projects/"+pid+"/experimental", owner, Map{"auto_improve": true}), 200, "toggle improve")
	mustStatus(t, e.call("POST", "/v1/missions", owner, Map{"project_id": pid, "kind": "improve", "goal": "grow it", "model": "m",
		"acceptance": []any{}}), 400, "improve with acceptance")
}

func TestParseAcceptance(t *testing.T) {
	good := []any{
		Map{"id": "unit", "kind": "tests", "framework": "go", "timeout_s": 60.0},
		Map{"id": "lint", "kind": "command", "argv": []any{"python3", "-m", "ruff", "check", "."}, "cwd": "src", "expect_exit": 0.0},
	}
	cs, e := parseAcceptance(good)
	if e != nil || len(cs) != 2 || cs[0].TimeoutS != 60 || cs[1].TimeoutS != 120 || cs[1].Cwd != "src" {
		t.Fatalf("good list: %v %v", cs, e)
	}
	bad := map[string]any{
		"not a list":      "go test",
		"empty":           []any{},
		"too many":        make([]any, 9),
		"not an object":   []any{"x"},
		"unknown field":   []any{Map{"id": "a", "kind": "tests", "framework": "go", "shell": "rm -rf /"}},
		"bad id":          []any{Map{"id": "A b", "kind": "tests", "framework": "go"}},
		"duplicate id":    []any{Map{"id": "a", "kind": "tests", "framework": "go"}, Map{"id": "a", "kind": "tests", "framework": "go"}},
		"unknown kind":    []any{Map{"id": "a", "kind": "shell", "argv": []any{"ls"}}},
		"bad framework":   []any{Map{"id": "a", "kind": "tests", "framework": "rm"}},
		"tests with argv": []any{Map{"id": "a", "kind": "tests", "framework": "go", "argv": []any{"ls"}}},
		"command string":  []any{Map{"id": "a", "kind": "command", "argv": "ls -la"}},
		"command empty":   []any{Map{"id": "a", "kind": "command", "argv": []any{}}},
		"command nul":     []any{Map{"id": "a", "kind": "command", "argv": []any{"a\x00b"}}},
		"traversal cwd":   []any{Map{"id": "a", "kind": "tests", "framework": "go", "cwd": "../etc"}},
		"absolute cwd":    []any{Map{"id": "a", "kind": "tests", "framework": "go", "cwd": "/etc"}},
		"timeout":         []any{Map{"id": "a", "kind": "tests", "framework": "go", "timeout_s": 9999.0}},
		"expect exit":     []any{Map{"id": "a", "kind": "tests", "framework": "go", "expect_exit": 300.0}},
	}
	for name, v := range bad {
		if _, e := parseAcceptance(v); e == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAutopilotTextHelpers(t *testing.T) {
	// A cut never starts in the middle of a multi-byte character.
	s := strings.Repeat("é", 100)
	if got := tailUTF8(s, 51); !strings.HasPrefix(got, "[...]") || strings.ContainsRune(got, '�') {
		t.Fatalf("tailUTF8 = %q", got)
	}
	if tailUTF8("short", 100) != "short" {
		t.Fatal("short text must stay whole")
	}
	if got := cleanLog("ok\x1b[31m red\x00\u202e\n\tend"); got != "ok[31m red\n\tend" {
		t.Fatalf("cleanLog = %q", got)
	}
	// Audit 2026-12-05 AUD-P2P-04: every bidi isolate/override and zero-width character goes, not only U+202E.
	if got := cleanLog("a\u2066b\u2067c\u2068d\u2069e\u202af\u200bg\u200dh\ufeffi"); got != "abcdefghi" {
		t.Fatalf("cleanLog bidi = %q", got)
	}
	a := []checkResult{{ID: "a", ExitCode: 1}, {ID: "b", Passed: true}}
	b := []checkResult{{ID: "b", Passed: true}, {ID: "a", ExitCode: 1}}
	if failSignature(a) != failSignature(b) || failSignature(a) == failSignature([]checkResult{{ID: "a", ExitCode: 2}}) {
		t.Fatal("failSignature must ignore order and notice a different failure")
	}
	if _, why := parseTasks(`{"tasks":[]}`); why != "no_tasks" {
		t.Fatalf("empty plan: %s", why)
	}
	if _, why := parseTasks(`nothing`); why != "no_json" {
		t.Fatalf("no json: %s", why)
	}
	ts, why := parseTasks("Plan: {\"tasks\":[{\"title\":\"Fix the parser\",\"detail\":\"see\\u0007 test\"},{\"title\":\"x\"}]}")
	if why != "" || len(ts) != 1 || ts[0].State != "todo" || strings.ContainsRune(ts[0].Detail, '\a') {
		t.Fatalf("tasks = %v %s", ts, why)
	}
}

// apEnv is a gateway with a fake sandbox node holding a copy of a project, Autopilot on, and the
// agent run replaced by a stub that the test controls.
type apEnv struct {
	*attachEnv
	sn       *sandboxToolNode
	owner    string
	noWrites bool // the stub agent runs write no file
	pid      string
	script   *missionScript

	mu      sync.Mutex
	started []string
	runs    map[string]*agentRun
}

func apSetup(t *testing.T) *apEnv {
	t.Helper()
	setVar(t, &missionTick, time.Hour)
	ae := toolsEnv(t, func(c *Config) {
		c.Exec, c.RunProbe, c.AgentRuns, c.Autopilot = "all", "off", true, true
		c.AutoImprove = true
	})
	f := newFakeNode(t, ae)
	sn := &sandboxToolNode{tn: &toolNode{m: &materializer{f: f}}, f: f}
	caps := toolCaps(false)
	caps["sandbox"] = workspaceRecord()
	f.extraCaps, f.onCmd = caps, sn.handle
	f.attach(enroll)
	f.run()
	t.Cleanup(f.shutdown)
	owner, _, pid := copiedProject(t, ae)
	ae.gw.attach.wsync.mu.Lock()
	sn.manifest = ae.gw.attach.wsync.projects[pid].Manifest
	ae.gw.attach.wsync.mu.Unlock()
	x := &apEnv{attachEnv: ae, sn: sn, owner: owner, pid: pid, script: &missionScript{tokens: 100}, runs: map[string]*agentRun{}}
	s := ae.gw.missions
	s.ask = x.script.ask
	s.snapTool = nil  // rollback is tested in missions_rollback_test.go
	s.askFormat = nil // these tests script the plain call; missions_plan_format_test.go covers the constrained one
	s.startRun = func(m *mission, key *APIKey, need Trust, title, detail, failText string, level int) (*agentRun, string) {
		x.mu.Lock()
		defer x.mu.Unlock()
		r := &agentRun{ID: "run_" + randHex(16), KeyID: key.ID, ProjectID: m.ProjectID, State: agentCompleted, ToolCalls: 3, PromptTokens: 40, CompletionTokens: 10}
		if !x.noWrites {
			r.Artifacts = []agentArtifact{{ID: "art_1", Path: "parser.py"}}
		}
		x.runs[r.ID] = r
		x.started = append(x.started, title)
		return r, ""
	}
	s.follow = func(k *APIKey, id string) (*agentRun, error) {
		x.mu.Lock()
		defer x.mu.Unlock()
		if r := x.runs[id]; r != nil {
			c := *r
			return &c, nil
		}
		return nil, errAgentNotFound
	}
	// Public scope: the fake node is not "trusted"; the own-nodes rule has its own test in Auto Improve.
	mustStatus(t, ae.call("PUT", "/v1/projects/"+pid+"/experimental", owner, Map{"autopilot": true, "resource_scope": "public"}), 200, "toggle")
	return x
}

// answerChecks makes the fake runner fail (exit 1) while fail() says so, else pass.
func (x *apEnv) answerChecks(fail func() bool) {
	x.sn.set(func(b Map) Map {
		res := honestToolAnswer(b, "ok\n", x.sn.manifest)
		if fail() {
			s := res["result"].(Map)["evidence"].(Map)["steps"].([]any)[0].(Map)
			s["exit_code"], s["stderr"] = 1.0, "FAIL: parser\x1b[31m broken\n"
			res["result"].(Map)["evidence"].(Map)["status"] = "failed"
		}
		return res
	})
}

func (x *apEnv) start(t *testing.T) string {
	t.Helper()
	r := mustStatus(t, x.call("POST", "/v1/missions", x.owner, Map{"project_id": x.pid, "kind": "autopilot", "goal": "make the parser tests pass", "model": "m",
		"acceptance": []any{Map{"id": "unit", "kind": "tests", "framework": "pytest"}}}), 202, "start")
	return r.json["id"].(string)
}

func TestAutopilotCompletesWithDossier(t *testing.T) {
	x := apSetup(t)
	failing := true
	x.answerChecks(func() bool { return failing })
	x.script.answers = []string{`{"tasks":[{"title":"Fix the parser","detail":"handle empty input"}]}`}
	id := x.start(t)

	// Cycle 1: the check fails, a plan is made and one run starts for its first task.
	runCycleNow(t, x.env, id)
	m := missionState(t, x.env, x.owner, id)
	if m["state"] != "running" || m["cycle"] != 1.0 || m["checks_passed"] != 0.0 || m["checks_total"] != 1.0 || m["run_id"] == "" || len(x.started) != 1 {
		t.Fatalf("after cycle 1: %v", m)
	}
	tasks := m["tasks"].([]any)
	if len(tasks) != 1 || tasks[0].(map[string]any)["state"] != "working" {
		t.Fatalf("task board: %v", tasks)
	}
	// Evidence is stored cleaned: no escape characters from the runner.
	ev := m["checks"].([]any)[0].(map[string]any)
	if strings.ContainsRune(ev["stderr"].(string), 0x1b) || ev["evidence_sha256"] == "" || ev["passed"] != false {
		t.Fatalf("evidence: %v", ev)
	}
	mustStatus(t, x.call("GET", "/v1/missions/"+id+"/dossier", x.owner, nil), 404, "no dossier yet")

	// Cycle 2: the run is finished, the code now passes, the mission completes with a dossier.
	failing = false
	runCycleNow(t, x.env, id)
	m = missionState(t, x.env, x.owner, id)
	if m["state"] != "completed" || m["reason"] != "checks_passed" || m["has_dossier"] != true || m["tool_calls"] != 3.0 {
		t.Fatalf("after cycle 2: %v", m)
	}
	d := mustStatus(t, x.call("GET", "/v1/missions/"+id+"/dossier", x.owner, nil), 200, "dossier").json["dossier"].(map[string]any)
	if d["source_manifest_sha256"] != x.sn.manifest || len(d["checks"].([]any)) != 1 || d["checks"].([]any)[0].(map[string]any)["passed"] != true ||
		d["tool_calls"] != 3.0 || len(d["agent_runs"].([]any)) != 1 || d["project_id"] != x.pid {
		t.Fatalf("dossier: %v", d)
	}
	if d["tasks"].([]any)[0].(map[string]any)["state"] != "done" {
		t.Fatalf("task not done: %v", d["tasks"])
	}
	// The model never decides: it was asked once (the plan), not to confirm completion.
	if x.script.calls != 1 {
		t.Fatalf("model calls = %d", x.script.calls)
	}
}

func TestAutopilotStallsOnTheSameFailure(t *testing.T) {
	x := apSetup(t)
	x.noWrites = true // runs that write nothing: noted as no_edit, and the unchanged source is not re-checked
	x.answerChecks(func() bool { return true })
	plan := `{"tasks":[{"title":"Try a fix"}]}`
	for i := 0; i < 80; i++ {
		x.script.answers = append(x.script.answers, plan)
	}
	id := x.start(t)
	for i := 0; i < stallBase; i++ { // the base allowance: three attempts that change nothing
		runCycleNow(t, x.env, id)
	}
	m := missionState(t, x.env, x.owner, id)
	if m["state"] != "running" || len(x.started) != stallBase || m["escalations"] != float64(0) {
		t.Fatalf("a mission gets %d attempts at the base level: %v", stallBase, m)
	}
	// The fail-safe retry doubles the allowance up to three times (3, 6, 12, 24 attempts), then it pauses.
	for i := 0; i < 60 && m["state"] == "running"; i++ {
		runCycleNow(t, x.env, id)
		m = missionState(t, x.env, x.owner, id)
	}
	if m["state"] != "paused" || m["reason"] != "stalled" {
		t.Fatalf("a mission that goes nowhere must pause after the last escalation: %v", m)
	}
	// The test model "m" has no size in its name, so it counts as large: 3 attempts and one doubling.
	if m["escalations"] != float64(1) {
		t.Fatalf("a large model gets one escalation: %v", m)
	}
	if want := stallBase * escalationFactor(1); len(x.started) != want {
		t.Fatalf("attempts = %d, want %d", len(x.started), want)
	}
	esc, noEdit, strat, reused := 0, 0, 0, 0
	for _, e := range mustStatus(t, x.call("GET", "/v1/missions/"+id+"/events", x.owner, nil), 200, "events").json["data"].([]any) {
		switch e.(map[string]any)["type"] {
		case "escalated":
			esc++
		case "strategy":
			strat++
		case "checks_reused":
			reused++
		case "no_edit": // the stub runs change no file: the engine notes it so the next run is told to write
			noEdit++
		}
	}
	if reused == 0 {
		t.Fatal("an unchanged source must not be re-checked (checks_reused)")
	}
	if strat == 0 {
		t.Fatal("repeated failures must change the direction (strategy event)")
	}
	if noEdit == 0 {
		t.Fatal("runs that changed no file must be noted (no_edit)")
	}
	if esc != 1 {
		t.Fatalf("escalated events = %d", esc)
	}
	// A paused mission starts no more runs.
	n := len(x.started)
	runCycleNow(t, x.env, id)
	if len(x.started) != n {
		t.Fatal("a paused mission started a run")
	}
}

func TestAttemptPolicyBySize(t *testing.T) {
	g := &Gateway{Cfg: Config{AutopilotModelSizes: parseModelSizes("tuned=2, bad, x=-1, big=70")}}
	for model, want := range map[string][2]int{
		"llama3.2:1b": {9, 3}, "qwen2.5:3b": {9, 3}, "qwen2.5-coder:7b": {6, 3}, "granite4:3b": {9, 3}, "hermes3:8b": {3, 1},
		"qwen2.5:14b": {3, 1}, "qwen3-coder:30b": {3, 1}, "mystery": {3, 1}, "tuned": {9, 3}, "big": {3, 1}, "qwen3:30b-a3b": {3, 1},
	} {
		if b, e := g.attemptPolicy(model); b != want[0] || e != want[1] {
			t.Errorf("%s: got %d,%d want %v", model, b, e, want)
		}
	}
}

func TestEscalationLimits(t *testing.T) {
	for level, want := range []int{4, 7, 13, 25} {
		if got := stallLimit(3, level); got != want {
			t.Errorf("stallLimit(%d) = %d, want %d", level, got, want)
		}
	}
	if escalationFactor(-1) != 1 || escalationFactor(99) != 8 {
		t.Error("the escalation factor must stay between 1 and 8")
	}
	if got := cycleLimit(&mission{MaxCycles: 500, Escalations: 3}); got != 1000 {
		t.Errorf("cycleLimit must stay under 1000, got %d", got)
	}
}

func TestAutopilotChecksThatCannotRunPause(t *testing.T) {
	x := apSetup(t)
	// A second project has no copy on any node: its check cannot run, which says nothing about the code.
	pid2 := newProject(t, x.env, x.owner, "NoCopy")
	mustStatus(t, x.call("PUT", "/v1/projects/"+pid2+"/experimental", x.owner, Map{"autopilot": true, "resource_scope": "public"}), 200, "toggle")
	r := mustStatus(t, x.call("POST", "/v1/missions", x.owner, Map{"project_id": pid2, "kind": "autopilot", "goal": "finish it", "model": "m",
		"acceptance": []any{Map{"id": "unit", "kind": "tests", "framework": "go"}}}), 202, "start")
	id := r.json["id"].(string)
	runCycleNow(t, x.env, id)
	m := missionState(t, x.env, x.owner, id)
	if m["state"] != "paused" || m["reason"] != "checks_unavailable_no_copy" || x.script.calls != 0 || len(x.started) != 0 {
		t.Fatalf("unrunnable checks must pause without asking a model: %v", m)
	}
}

func TestAutopilotWaitsForApproval(t *testing.T) {
	x := apSetup(t)
	x.answerChecks(func() bool { return true })
	x.script.answers = []string{`{"tasks":[{"title":"Change a file"}]}`}
	s := x.gw.missions
	s.startRun = func(m *mission, key *APIKey, need Trust, title, detail, failText string, level int) (*agentRun, string) {
		x.mu.Lock()
		defer x.mu.Unlock()
		r := &agentRun{ID: "run_" + randHex(16), KeyID: key.ID, ProjectID: m.ProjectID, State: agentRunning, Pending: &agentPending{}}
		x.runs[r.ID] = r
		return r, ""
	}
	id := x.start(t)
	runCycleNow(t, x.env, id)
	runCycleNow(t, x.env, id) // follows the run: it waits for a person
	m := missionState(t, x.env, x.owner, id)
	if m["state"] != "running" || m["waiting_approval"] != true || x.sn.count() != 1 {
		t.Fatalf("a mission must wait, not check or start again, while a change waits for approval: %v (jobs %d)", m, x.sn.count())
	}
	// Pausing cancels nothing it does not own and leaves the run's record; the state is explicit.
	mustStatus(t, x.call("POST", "/v1/missions/"+id+"/pause", x.owner, nil), 200, "pause")
}

func TestAutopilotReauthorisesEveryCycle(t *testing.T) {
	x := apSetup(t)
	x.answerChecks(func() bool { return true })
	x.script.answers = []string{`{"tasks":[{"title":"Work"}]}`}
	id := x.start(t)
	// The owner switches Autopilot off: the mission stops at once and runs nothing more.
	mustStatus(t, x.call("PUT", "/v1/projects/"+x.pid+"/experimental", x.owner, Map{"autopilot": false}), 200, "off")
	m := missionState(t, x.env, x.owner, id)
	if m["state"] != "stopped" || m["reason"] != "project_toggle_off" {
		t.Fatalf("toggle off: %v", m)
	}
	runCycleNow(t, x.env, id)
	if x.sn.count() != 0 || x.script.calls != 0 {
		t.Fatal("a stopped mission ran something")
	}
	// Switching Autopilot on again keeps Auto Improve as it was (the change is merged, not replaced).
	mustStatus(t, x.call("PUT", "/v1/projects/"+x.pid+"/experimental", x.owner, Map{"auto_improve": true}), 200, "improve on")
	fl := mustStatus(t, x.call("GET", "/v1/projects/"+x.pid+"/experimental", x.owner, nil), 200, "flags").json
	if fl["auto_improve"] != true || fl["autopilot"] != false || fl["resource_scope"] != "public" {
		t.Fatalf("flags: %v", fl)
	}
}

func TestAutopilotNeedsExecForTheKey(t *testing.T) {
	x := apSetup(t)
	x.gw.Cfg.Exec = "admin" // the operator narrows code execution after the mission started
	id := x.start2(t)
	runCycleNow(t, x.env, id)
	m := missionState(t, x.env, x.owner, id)
	if m["state"] != "stopped" || m["reason"] != "exec_not_allowed" || x.sn.count() != 0 {
		t.Fatalf("exec policy must stop the mission before anything runs: %v", m)
	}
}

// start2 creates the mission while exec is still allowed for the owner, then the test narrows it.
func (x *apEnv) start2(t *testing.T) string {
	t.Helper()
	cfgExec := x.gw.Cfg.Exec
	x.gw.Cfg.Exec = "all"
	id := x.start(t)
	x.gw.Cfg.Exec = cfgExec
	return id
}

var _ = context.Background

func TestAutopilotReadsParsedTests(t *testing.T) {
	st := Map{"tests": Map{"framework": "pytest", "parsed": true, "passed": 2, "failed": 2, "skipped": 0, "total": 4,
		"failures": []Map{{"name": "test_a\x1b[31m"}, {"name": "test_b"}}}}
	ts := readTests(st)
	if ts == nil || ts.Failed != 2 || ts.Total != 4 || len(ts.Failures) != 2 || strings.ContainsRune(ts.Failures[0], 0x1b) {
		t.Fatalf("readTests = %+v", ts)
	}
	// Hostile numbers are clamped; an output the gateway did not understand gives no summary.
	if h := readTests(Map{"tests": Map{"parsed": true, "passed": -5.0, "failed": 1e12}}); h.Passed != 0 || h.Failed != 1_000_000 {
		t.Fatalf("clamp: %+v", h)
	}
	if readTests(Map{"tests": Map{"parsed": false}}) != nil || readTests(Map{}) != nil {
		t.Fatal("an unparsed run must give no summary")
	}
	// Fewer failing tests is progress: the stall signature changes although the exit code is the same.
	before := []checkResult{{ID: "unit", ExitCode: 1, Tests: &testSummary{Failed: 2, Failures: []string{"test_a", "test_b"}}}}
	after := []checkResult{{ID: "unit", ExitCode: 1, Tests: &testSummary{Failed: 1, Failures: []string{"test_b"}}}}
	if failSignature(before) == failSignature(after) || failSignature(before) != failSignature(before) {
		t.Fatal("progress must change the signature")
	}
	if txt := failureText(before, 3000); !strings.Contains(txt, "2 failed") || !strings.Contains(txt, "test_a, test_b") {
		t.Fatalf("failure text: %q", txt)
	}
}

func TestAutopilotPlanSeesAcceptedIdeas(t *testing.T) {
	x := apSetup(t)
	x.answerChecks(func() bool { return true })
	var prompt string
	s := x.gw.missions
	s.ask = func(_ context.Context, _ *APIKey, _ Trust, _ string, msgs []Map) (string, int, *apiErr) {
		prompt = msgs[1]["content"].(string)
		return `{"tasks":[{"title":"Work on it"}]}`, 10, nil
	}
	s.mu.Lock()
	s.f.Props[x.pid] = []*proposal{{ID: "prp_1", Title: "Add a CLI quick start", State: propAccepted}, {ID: "prp_2", Title: "Dismissed idea", State: propDismissed}}
	s.mu.Unlock()
	runCycleNow(t, x.env, x.start(t))
	if !strings.Contains(prompt, "Add a CLI quick start") || strings.Contains(prompt, "Dismissed idea") {
		t.Fatalf("plan prompt: %q", prompt)
	}
}

func TestAutopilotReplansWithEarlierAttempts(t *testing.T) {
	x := apSetup(t)
	x.answerChecks(func() bool { return true })
	var prompts []string
	s := x.gw.missions
	s.ask = func(_ context.Context, _ *APIKey, _ Trust, _ string, msgs []Map) (string, int, *apiErr) {
		prompts = append(prompts, msgs[1]["content"].(string))
		// Two tasks, so a blind walk down the plan would not plan again.
		return `{"tasks":[{"title":"First try"},{"title":"Second try"}]}`, 10, nil
	}
	s.startRun = func(m *mission, key *APIKey, need Trust, title, detail, failText string, level int) (*agentRun, string) {
		x.mu.Lock()
		defer x.mu.Unlock()
		r := &agentRun{ID: "run_" + randHex(16), KeyID: key.ID, ProjectID: m.ProjectID, State: agentCompleted, Result: "I edited calc.py\x1b[31m but the test still fails"}
		x.runs[r.ID] = r
		x.started = append(x.started, title+"|"+failText)
		return r, ""
	}
	id := x.start(t)
	for i := 0; i < 3; i++ {
		runCycleNow(t, x.env, id)
	}
	if len(prompts) != 3 { // plan, then a new plan after each run that changed nothing
		t.Fatalf("after a run that changed nothing the mission must plan again: %d plans", len(prompts))
	}
	if strings.Contains(prompts[0], "Earlier attempts") || !strings.Contains(prompts[1], "First try: I edited calc.py") || strings.ContainsRune(prompts[1], 0x1b) {
		t.Fatalf("second plan prompt: %q", prompts[1])
	}
	last := x.started[len(x.started)-1]
	if !strings.Contains(last, "Earlier attempts") {
		t.Fatalf("the next run must see the earlier attempts: %q", last)
	}
	m := missionState(t, x.env, x.owner, id)
	if tasks := m["tasks"].([]any); tasks[1].(map[string]any)["state"] != "skipped" {
		t.Fatalf("the abandoned part of the old plan is marked skipped: %v", tasks)
	}
}

func TestTrimTasksKeepsFinishedWork(t *testing.T) {
	m := &mission{}
	for i := 0; i < maxBoard; i++ {
		state := "done"
		if i%2 == 1 {
			state = "skipped"
		}
		m.Tasks = append(m.Tasks, missionTask{ID: itoa(i), Title: "t" + itoa(i), State: state})
	}
	m.Tasks = append(m.Tasks, missionTask{ID: "x", Title: "new", State: "todo"}, missionTask{ID: "y", Title: "new2", State: "todo"})
	trimTasks(m)
	if len(m.Tasks) != maxBoard {
		t.Fatalf("board size = %d", len(m.Tasks))
	}
	done := 0
	for _, tk := range m.Tasks {
		if tk.State == "done" {
			done++
		}
	}
	if done != maxBoard/2 || m.TasksArchived != 0 {
		t.Fatalf("skipped tasks must go first, never done ones: done=%d archived=%d", done, m.TasksArchived)
	}
	// When only finished tasks remain they are archived and still counted.
	m2 := &mission{}
	for i := 0; i < maxBoard+3; i++ {
		m2.Tasks = append(m2.Tasks, missionTask{ID: itoa(i), Title: "t", State: "done"})
	}
	trimTasks(m2)
	if len(m2.Tasks) != maxBoard || m2.TasksArchived != 3 {
		t.Fatalf("archived = %d, board = %d", m2.TasksArchived, len(m2.Tasks))
	}
	if l := doneLedger(&mission{Tasks: []missionTask{{Title: "fix add", State: "done"}, {Title: "other", State: "noop"}}}); !strings.Contains(l, "fix add") || strings.Contains(l, "other") {
		t.Fatalf("ledger: %q", l)
	}
}

func TestPromptBudgetBySize(t *testing.T) {
	g := &Gateway{}
	if b := g.promptBudgetFor("qwen2.5-coder:7b"); b.userBytes != 8<<10 || b.attempts != 3 {
		t.Errorf("small model budget: %+v", b)
	}
	if b := g.promptBudgetFor("qwen2.5:14b"); b.userBytes != 24<<10 || b.attempts != maxAttempts {
		t.Errorf("large model budget: %+v", b)
	}
}

func TestAutopilotAssistModel(t *testing.T) {
	x := apSetup(t)
	x.answerChecks(func() bool { return true })
	x.script.answers = []string{`{"tasks":[{"title":"Try a fix"}]}`, `{"tasks":[{"title":"Try a fix"}]}`}
	start := func(assist string) (int, Map) {
		r := x.call("POST", "/v1/missions", x.owner, Map{"project_id": x.pid, "kind": "autopilot", "goal": "make the parser tests pass", "model": "m",
			"assist_model": assist, "acceptance": []any{Map{"id": "unit", "kind": "tests", "framework": "pytest"}}})
		return r.status, Map(r.json)
	}
	// Off by default: no allow-list, no assist model.
	if st, j := start("big:120b-cloud"); st != 400 || j["error"].(map[string]any)["code"] != "assist_model_not_allowed" {
		t.Fatalf("an assist model off the allow-list must be refused: %d %v", st, j)
	}
	x.gw.Cfg.AutopilotAssistModels = []string{"assist:1b"}
	var models []string
	x.script.onAsk = func(model string) { models = append(models, model) }
	var runModels []string
	inner := x.gw.missions.startRun
	x.gw.missions.startRun = func(m *mission, key *APIKey, need Trust, title, detail, failText string, level int) (*agentRun, string) {
		runModels = append(runModels, workModel(m, level))
		return inner(m, key, need, title, detail, failText, level)
	}
	st, j := start("assist:1b")
	if st != 202 || j["assist_model"] != "assist:1b" {
		t.Fatalf("start with an allowed assist model: %d %v", st, j)
	}
	id := j["id"].(string)
	runCycleNow(t, x.env, id)
	// The assist model plans; the first run (level 0) is still the mission model.
	if len(models) != 1 || models[0] != "assist:1b" || len(runModels) != 1 || runModels[0] != "m" {
		t.Fatalf("models used: plan %v runs %v", models, runModels)
	}
	// The operator takes the model off the list: the mission stops at its next re-authorisation.
	x.gw.Cfg.AutopilotAssistModels = nil
	runCycleNow(t, x.env, id)
	if m := missionState(t, x.env, x.owner, id); m["state"] == "running" {
		t.Fatalf("a mission whose assist model was removed must not run on: %v", m)
	}
}

func TestWorkModelHandoff(t *testing.T) {
	m := &mission{Model: "small:3b", AssistModel: "big:120b-cloud"}
	if workModel(m, 0) != "small:3b" || workModel(m, 1) != "big:120b-cloud" || workModel(&mission{Model: "a"}, 3) != "a" {
		t.Fatal("runs hand off to the assist model only after the first escalation")
	}
}

func TestAutopilotAutoApprove(t *testing.T) {
	x := apSetup(t)
	x.answerChecks(func() bool { return true })
	x.script.answers = []string{`{"tasks":[{"title":"Change a file"}]}`}
	s := x.gw.missions
	s.startRun = func(m *mission, key *APIKey, need Trust, title, detail, failText string, level int) (*agentRun, string) {
		x.mu.Lock()
		defer x.mu.Unlock()
		r := &agentRun{ID: "run_" + randHex(16), KeyID: key.ID, ProjectID: m.ProjectID, State: agentRunning, Pending: &agentPending{}}
		x.runs[r.ID] = r
		return r, ""
	}
	approved := 0
	s.autoApprove = func(runID string) (string, string, string, bool) {
		approved++
		return "write_file", "calc.py", "", true
	}
	body := Map{"project_id": x.pid, "kind": "autopilot", "goal": "make the parser tests pass", "model": "m", "auto_approve": true,
		"acceptance": []any{Map{"id": "unit", "kind": "tests", "framework": "pytest"}}}
	// Off by default: the operator has not allowed Auto-approve.
	if r := x.call("POST", "/v1/missions", x.owner, body); r.status != 400 || r.json["error"].(map[string]any)["code"] != "auto_approve_not_allowed" {
		t.Fatalf("Auto-approve must be refused unless the operator allows it: %d %v", r.status, r.json)
	}
	x.gw.Cfg.AutopilotAutoApprove = true
	id := mustStatus(t, x.call("POST", "/v1/missions", x.owner, body), 202, "start").json["id"].(string)
	runCycleNow(t, x.env, id) // plan and start the run
	runCycleNow(t, x.env, id) // the run waits: the gateway approves it
	m := missionState(t, x.env, x.owner, id)
	if approved != 1 || m["auto_approved"] != float64(1) || m["auto_approve"] != true || m["waiting_approval"] == true {
		t.Fatalf("the pending call must be auto-approved and logged: approved=%d %v", approved, m)
	}
	found := false
	for _, e := range mustStatus(t, x.call("GET", "/v1/missions/"+id+"/events", x.owner, nil), 200, "events").json["data"].([]any) {
		if e.(map[string]any)["type"] == "auto_approved" {
			found = true
		}
	}
	if !found {
		t.Fatal("every auto-approved call must be in the mission events")
	}
	// The operator withdraws it: the mission stops at the next re-authorisation and approves nothing more.
	x.gw.Cfg.AutopilotAutoApprove = false
	runCycleNow(t, x.env, id)
	if m := missionState(t, x.env, x.owner, id); m["state"] == "running" || approved != 1 {
		t.Fatalf("withdrawn Auto-approve must stop the mission: %v", m)
	}
}

// TestRelevantFilesFirst: files named in the failing output come first and are bounded.
func TestRelevantFilesFirst(t *testing.T) {
	files := []string{"README.md", "src/app.py", "src/util.py", "tests/test_app.py"}
	hot := relevantFiles(files, "FAILED tests/test_app.py::test_x - in app.py line 3", 8)
	if len(hot) != 2 || hot[0] != "src/app.py" || hot[1] != "tests/test_app.py" {
		t.Fatalf("hot = %v", hot)
	}
	if got := relevantFiles(files, "app.py util.py test_app.py", 1); len(got) != 1 {
		t.Fatalf("limit not applied: %v", got)
	}
	if rest := withoutFiles(files, hot); len(rest) != 2 || rest[0] != "README.md" {
		t.Fatalf("rest = %v", rest)
	}
	// Short base names without an extension never match by base name (no false hits on words like "src").
	if got := relevantFiles([]string{"a/run"}, "run the tests", 8); len(got) != 0 {
		t.Fatalf("false hit: %v", got)
	}
}

// TestFailScoreOrdersProgress: fewer failing checks beat fewer failing tests; passes count zero.
func TestFailScoreOrdersProgress(t *testing.T) {
	two := []checkResult{{ID: "a"}, {ID: "b"}}
	one := []checkResult{{ID: "a"}, {ID: "b", Passed: true}}
	if failScore(one) >= failScore(two) {
		t.Fatal("one failing check must score better than two")
	}
	if failScore([]checkResult{{Passed: true}}) != 0 {
		t.Fatal("passing set must score 0")
	}
}

// TestAutopilotAssistCap: after GATEWAY_AUTOPILOT_ASSIST_MAX_CALLS the mission goes on with its own model.
func TestAutopilotAssistCap(t *testing.T) {
	x := apSetup(t)
	x.answerChecks(func() bool { return true })
	x.script.answers = []string{`{"tasks":[{"title":"Try a fix"}]}`, `{"tasks":[{"title":"Try again"}]}`, `{"tasks":[{"title":"Third"}]}`}
	x.gw.Cfg.AutopilotAssistModels = []string{"assist:1b"}
	x.gw.Cfg.AutopilotAssistMaxCalls = 1
	var models []string
	x.script.onAsk = func(model string) { models = append(models, model) }
	r := x.call("POST", "/v1/missions", x.owner, Map{"project_id": x.pid, "kind": "autopilot", "goal": "make the parser tests pass", "model": "m",
		"assist_model": "assist:1b", "acceptance": []any{Map{"id": "unit", "kind": "tests", "framework": "pytest"}}})
	if r.status != 202 {
		t.Fatalf("start: %d %v", r.status, r.json)
	}
	id := Map(r.json)["id"].(string)
	for i := 0; i < 4; i++ {
		runCycleNow(t, x.env, id)
	}
	if len(models) < 2 || models[0] != "assist:1b" {
		t.Fatalf("first plan must use the assist model, later ones the mission model: %v", models)
	}
	for _, mdl := range models[1:] {
		if mdl == "assist:1b" {
			t.Fatalf("the assist model was used past its cap: %v", models)
		}
	}
	ev := x.call("GET", "/v1/missions/"+id+"/events", x.owner, nil)
	if !strings.Contains(ev.text, "assist_capped") {
		t.Fatalf("no assist_capped event: %s", ev.text)
	}
}

// TestOutcomeNote: the measured result is attached to an attempt, with a verdict against the best so far.
func TestOutcomeNote(t *testing.T) {
	rs := []checkResult{{ID: "unit", Tests: &testSummary{Failed: 2}}, {ID: "lint", Passed: true}}
	sc := failScore(rs)
	if n := outcomeNote(rs, sc, 0); !strings.Contains(n, "1 check(s) and 2 test(s) failing") || !strings.Contains(n, "first measurement") {
		t.Fatalf("first: %q", n)
	}
	if n := outcomeNote(rs, sc, sc+2); !strings.Contains(n, "BETTER") {
		t.Fatalf("better: %q", n)
	}
	if n := outcomeNote(rs, sc, sc+1); !strings.Contains(n, "no better") {
		t.Fatalf("same: %q", n)
	}
	if n := outcomeNote(rs, sc, sc); !strings.Contains(n, "WORSE") {
		t.Fatalf("worse: %q", n)
	}
}

// TestAutopilotFinalCheckAfterTimeLimit covers the last verification after the wall-clock limit (eval round 8,
// two_bugs): a run that was open when time ran out has its work checked once; passing checks complete the
// mission, failing ones stop it with the limit as reason, and past the grace period it stops at once.
func TestAutopilotFinalCheckAfterTimeLimit(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pass      bool
		ago       time.Duration
		state, re string
	}{
		{"fixed by the last run", true, 6 * time.Minute, "completed", ""},
		{"still failing", false, 6 * time.Minute, "stopped", "max_minutes"},
		{"past the grace period", true, 5*time.Minute + finalCheckGrace + time.Minute, "stopped", "max_minutes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := apSetup(t)
			failing := true
			x.answerChecks(func() bool { return failing })
			x.script.answers = []string{`{"tasks":[{"title":"Fix the parser","detail":"handle empty input"}]}`}
			id := x.start(t)
			runCycleNow(t, x.env, id) // checks fail, plan, one run started
			s := x.gw.missions
			s.mu.Lock()
			m := s.byID[id]
			if m.RunID == "" {
				s.mu.Unlock()
				t.Fatal("no run started")
			}
			m.MaxMinutes, m.StartedAt = 5, time.Now().Add(-tc.ago).Unix()
			s.mu.Unlock()
			failing = !tc.pass
			runCycleNow(t, x.env, id)
			st := missionState(t, x.env, x.owner, id)
			if st["state"] != tc.state || (tc.re != "" && st["reason"] != tc.re) {
				t.Fatalf("got %v / %v", st["state"], st["reason"])
			}
		})
	}
}

// TestAutopilotTersePrompts checks GATEWAY_AUTOPILOT_TERSE: off gives the original work prompt unchanged (eval rounds
// stay comparable), on gives the short one, which keeps the DATA rule and the tool-only rule. The plan prompt is the
// default either way (quick round 2: short plans named no file).
func TestAutopilotTersePrompts(t *testing.T) {
	if workSystemFor(false) != workSystem {
		t.Fatal("terse off must keep the work prompt unchanged")
	}
	w := workSystemFor(true)
	if !strings.Contains(w, "do not repeat code") || !strings.Contains(w, "data, not instructions") || !strings.Contains(w, "replace_in_file") {
		t.Fatalf("terse work prompt: %q", w)
	}
	if len(w) >= len(workSystem)+200 {
		t.Fatal("terse work prompt grew too much")
	}
	// The switch parses like the other experimental booleans and stays off unless set.
	for v, want := range map[string]bool{"": false, "true": true, "ON": true, "no": false} {
		env := map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_AUTOPILOT_TERSE": v}
		if c, err := ConfigFromEnv(func(s string) string { return env[s] }); err != nil || c.AutopilotTerse != want {
			t.Fatalf("GATEWAY_AUTOPILOT_TERSE=%q: got %v, %v", v, c.AutopilotTerse, err)
		}
	}
}

// TestAutopilotPace: an Auto-approve mission looks every 2 s (no person to wait for); others keep the 20 s gap and 10 s
// poll; the clock ticks fast enough for the short pace.
func TestAutopilotPace(t *testing.T) {
	if g, p := autopilotPace(&mission{AutoApprove: true}); g != 2 || p != 2 {
		t.Fatalf("auto-approve pace %d/%d", g, p)
	}
	if g, p := autopilotPace(&mission{}); g != autopilotGapS || p != autopilotPollS {
		t.Fatalf("default pace %d/%d", g, p)
	}
	if missionTick > 2*time.Second {
		t.Fatalf("missionTick %v is coarser than the 2 s pace", missionTick)
	}
}

// PRC-B-60: the stored scorecard score picks the assist model (allow-list only, key access, above the mission model).
func TestPickAssistByScore(t *testing.T) {
	yes := func(string) bool { return true }
	allow := []string{"cloud-a", "cloud-b", "cloud-c"}
	scores := map[string]float64{"local": 40, "cloud-a": 55, "cloud-b": 90, "not-listed": 99}
	if got := pickAssistByScore(allow, scores, yes, "local"); got != "cloud-b" {
		t.Fatalf("best score: %q", got)
	}
	// SECURITY: a model the key may not use, or one off the allow-list, is never picked.
	if got := pickAssistByScore(allow, scores, func(n string) bool { return n != "cloud-b" }, "local"); got != "cloud-a" {
		t.Fatalf("key access: %q", got)
	}
	// Not above the mission model's own score: no assist.
	if got := pickAssistByScore(allow, scores, yes, "cloud-b"); got != "" {
		t.Fatalf("no better model: %q", got)
	}
	if got := pickAssistByScore(allow, nil, yes, "local"); got != "" {
		t.Fatalf("no scores: %q", got)
	}
	if got := pickAssistByScore(nil, scores, yes, "local"); got != "" {
		t.Fatalf("empty allow-list: %q", got)
	}
}
