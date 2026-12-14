package gateway

// tool_output_reducers_test.go -- unit and agent-run tests for the opt-in tool-output reducers (B3).
//
// Covered: the setting (off by default, "all", lists, a typo fails the start); which tool and argv get which
// reducer (data commands such as cat and grep never get more than exact-repeat folding); the fail-safe that sends
// the original back when a reducer would lose a failure line; passing-test output that mentions "error" being
// dropped without tripping the fail-safe; untracked files named error.log being folded; the result not being
// changed in place; and a whole agent run where the model reads the shortened git status while the run records
// the bytes saved.

import (
	"fmt"
	"strings"
	"testing"
)

func TestToolReducerSetting(t *testing.T) {
	if got := parseToolReducers(""); got != nil {
		t.Fatalf("default: %v", got)
	}
	for _, off := range []string{"off", "none", "false", "0"} {
		if got := parseToolReducers(off); got != nil {
			t.Fatalf("%s: %v", off, got)
		}
	}
	if got := parseToolReducers("all"); strings.Join(got, ",") != strings.Join(toolReducerNames, ",") {
		t.Fatalf("all: %v", got)
	}
	c := &Config{ToolOutputReducers: parseToolReducers("go_test, Dedup")}
	if validToolReducerConfig(c) != nil || !c.reducerOn("go_test") || !c.reducerOn("dedup") || c.reducerOn("pytest") {
		t.Fatalf("list: %v", c.ToolOutputReducers)
	}
	// SECURITY: a typo fails the start (fail closed) instead of silently doing nothing.
	if err := validToolReducerConfig(&Config{ToolOutputReducers: parseToolReducers("go_test,gotest")}); err == nil {
		t.Fatal("unknown reducer accepted")
	}
	if d := DefaultConfig(); len(d.ToolOutputReducers) != 0 {
		t.Fatalf("default config: %v", d.ToolOutputReducers)
	}
}

func TestToolReduceKind(t *testing.T) {
	argv := func(a ...string) Map {
		l := make([]any, len(a))
		for i, s := range a {
			l[i] = s
		}
		return Map{"argv": l}
	}
	cases := []struct {
		tool string
		args Map
		kind string
		ok   bool
	}{
		{"git_status", Map{}, reducerGitStatus, true},
		{"run_tests", Map{"framework": "go"}, reducerGoTest, true},
		{"run_tests", Map{"framework": "pytest"}, reducerPytest, true},
		{"run_tests", Map{"framework": "npm"}, reducerBuildLog, true},
		{"run_tests", Map{"framework": "cargo"}, reducerBuildLog, true},
		{"run_command", argv("go", "test", "-v", "./..."), reducerGoTest, true},
		{"run_command", argv("/usr/local/go/bin/go", "vet", "./..."), reducerBuildLog, true},
		{"run_command", argv("go", "run", "."), "", true}, // a program's own output is data
		{"run_command", argv("python3", "-m", "pytest", "-x"), reducerPytest, true},
		{"run_command", argv("pytest"), reducerPytest, true},
		{"run_command", argv("python3", "-m", "mypy", "."), reducerBuildLog, true},
		{"run_command", argv("python3", "script.py"), "", true},
		{"run_command", argv("make", "-k"), reducerBuildLog, true},
		{"run_command", argv(`C:\tools\cargo.exe`, "build"), reducerBuildLog, true},
		{"run_command", argv("cat", "big.log"), "", true},
		{"run_command", argv("grep", "-rn", "x", "."), "", true},
		{"run_command", Map{}, "", true},
		{"run_python", Map{"code": "print(1)"}, "", true},
		// Never reduced: the full output of failed tests is asked for on purpose; diffs and files are content.
		{"rerun_failures", Map{"framework": "go"}, "", false},
		{"git_diff", Map{}, "", false},
		{"read_file", Map{}, "", false},
		{"test_matrix", Map{"framework": "go"}, "", false},
	}
	for _, c := range cases {
		if kind, ok := toolReduceKind(c.tool, c.args); kind != c.kind || ok != c.ok {
			t.Errorf("%s %v: got %q %v, want %q %v", c.tool, c.args, kind, ok, c.kind, c.ok)
		}
	}
}

// numbered returns n lines "prefix-i".
func numbered(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s-%d", prefix, i)
	}
	return out
}

func TestToolReducerFailSafe(t *testing.T) {
	on := func(string) bool { return true }
	text := strings.Join(append(numbered("compiling unit", 40), "error: linker failed", "done"), "\n")
	if r := reduceStream(reducerBuildLog, on, text); !r.changed || r.fallback || !strings.Contains(r.text, "error: linker failed") {
		t.Fatalf("honest build_log: %+v", r)
	}
	// A faulty reducer that drops the failure line: the fail-safe must send the original back.
	saved := typedReducers[reducerBuildLog]
	t.Cleanup(func() { typedReducers[reducerBuildLog] = saved })
	typedReducers[reducerBuildLog] = func(l []string) ([]string, map[string]bool, Map) { return l[:3], nil, nil }
	if r := reduceStream(reducerBuildLog, on, text); r.changed || !r.fallback || r.text != text {
		t.Fatalf("fail-safe did not catch a lost failure line: %+v", r)
	}
	// Short streams are never touched.
	short := strings.Join(numbered("x", reduceMinLines-1), "\n")
	if r := reduceStream(reducerBuildLog, on, short); r.changed || r.text != short {
		t.Fatalf("short stream changed: %+v", r)
	}
}

func TestReduceGoTestKeepsFailuresDropsPasses(t *testing.T) {
	var lines []string
	for i := 0; i < 15; i++ {
		lines = append(lines, fmt.Sprintf("=== RUN   TestOK%d", i), fmt.Sprintf("    a_test.go:%d: fine %d", i, i),
			fmt.Sprintf("--- PASS: TestOK%d (0.00s)", i))
	}
	// A passing test that logs an error message: dropped, and the fail-safe accepts it (proven passing output).
	lines = append(lines, "=== RUN   TestErrPath", "    a_test.go:50: expected error: not found", "--- PASS: TestErrPath (0.00s)")
	lines = append(lines, "=== RUN   TestBad", "=== RUN   TestBad/case_1", "    a_test.go:60: got 1, want 2",
		"=== RUN   TestBad/case_2", "    a_test.go:60: checking case 2", "--- FAIL: TestBad (0.00s)",
		"    --- FAIL: TestBad/case_1 (0.00s)", "    --- PASS: TestBad/case_2 (0.00s)", "FAIL",
		"FAIL\texample.com/m\t0.01s", "?   \texample.com/m/empty\t[no test files]", "FAIL")
	on := func(string) bool { return true }
	r := reduceStream(reducerGoTest, on, strings.Join(lines, "\n")+"\n")
	if !r.changed || r.fallback {
		t.Fatalf("not reduced: %+v", r)
	}
	for _, want := range []string{"=== RUN   TestBad/case_1", "a_test.go:60: got 1, want 2", "--- FAIL: TestBad (0.00s)",
		"--- FAIL: TestBad/case_1", "FAIL\texample.com/m\t0.01s"} {
		if !strings.Contains(r.text, want) {
			t.Errorf("lost %q:\n%s", want, r.text)
		}
	}
	for _, gone := range []string{"TestOK3", "expected error: not found", "checking case 2", "PASS: TestBad/case_2", "[no test files]"} {
		if strings.Contains(r.text, gone) {
			t.Errorf("kept %q:\n%s", gone, r.text)
		}
	}
	if r.extra["go_packages_without_tests"] != 1 || !strings.HasSuffix(r.text, "\n") {
		t.Fatalf("extra %v / trailing newline lost", r.extra)
	}
	// A test that never reports (a panic or timeout cut it short) keeps its output.
	cut := append(numbered("    a_test.go:1: step", 40), "panic: test timed out after 10m0s")
	cut = append([]string{"=== RUN   TestHang"}, cut...)
	if r := reduceStream(reducerGoTest, on, strings.Join(cut, "\n")); r.changed {
		t.Fatalf("unreported test output dropped: %s", r.text)
	}
}

func TestReduceGitStatusFoldsUntracked(t *testing.T) {
	lines := []string{"## main...origin/main [ahead 1]", " M src/app.py", "UU src/conflict.txt", "R  a.md -> docs/b.md"}
	for i := 0; i < 30; i++ {
		lines = append(lines, fmt.Sprintf("?? logs/error_%02d.log", i)) // file names that look like failures
	}
	for i := 0; i < 6; i++ {
		lines = append(lines, fmt.Sprintf("?? docs/draft%d.md", i)) // docs/ holds a tracked change: never folded
	}
	lines = append(lines, `?? "odd\tname.txt"`, "?? notes.txt")
	r := reduceStream(reducerGitStatus, func(string) bool { return true }, strings.Join(lines, "\n"))
	if !r.changed || r.fallback {
		t.Fatalf("not folded: %+v", r)
	}
	want := strings.Join(append(append([]string{lines[0], lines[1], lines[2], lines[3],
		"?? logs/ (30 untracked files below this folder)"}, lines[34:40]...), `?? "odd\tname.txt"`, "?? notes.txt"), "\n")
	if r.text != want {
		t.Fatalf("git status:\n%s\nwant\n%s", r.text, want)
	}
}

func TestDedupLeavesDataWhole(t *testing.T) {
	on := func(string) bool { return true }
	// The output of a data command: lines that differ only in numbers are different answers and stay.
	data := strings.Join(numbered("./pkg/mod.py:12:def handler", 60), "\n")
	if r := reduceStream("", on, data); r.changed {
		t.Fatalf("data command folded: %s", r.text)
	}
	// Exactly repeated lines are folded with their count, also for a data command.
	warn := "WARNING: cache miss for key models/index; using the slow path"
	rep := strings.Join(append(append(numbered("row", 30), strings.Split(strings.Repeat(warn+"\n", 10), "\n")[:10]...), "end"), "\n")
	r := reduceStream("", on, rep)
	if !r.changed || !strings.Contains(r.text, warn+"\n[... previous line repeated 9 more times ...]\nend") || !strings.Contains(r.text, "row-17") {
		t.Fatalf("exact repeats: %+v", r)
	}
	// Diagnostics (file:line: message), such as a table test's t.Errorf lines, are never folded as "similar".
	diag := strings.Join(append(numbered("    calc_test.go:108: Percent(1, 4) = 0, want", 40), "FAIL"), "\n")
	if r := reduceStream(reducerBuildLog, on, diag); strings.Contains(r.text, "similar lines omitted") || !strings.Contains(r.text, "want-20") {
		t.Fatalf("diagnostics folded: %s", r.text)
	}
	// In a log, a progress run that differs only in numbers is folded to its first and last line.
	logText := strings.Join(append(numbered("downloading shard", 50), "error: checksum mismatch"), "\n")
	r = reduceStream(reducerBuildLog, on, logText)
	if !r.changed || !strings.Contains(r.text, "error: checksum mismatch") || strings.Contains(r.text, "shard-20\n") {
		t.Fatalf("log progress: %+v", r)
	}
}

func TestReduceToolResultShapeAndNoMutation(t *testing.T) {
	big := strings.Join(append(numbered("cc -c unit", 60), "make: *** [Makefile:9: unit17.o] Error 1"), "\n")
	res := Map{"is_error": true, "untrusted": true, "structured": Map{"exit_code": 2, "stdout": big, "stderr": ""}}
	args := Map{"argv": []any{"make"}}

	off := &Gateway{}
	if got, saved, fb := off.reduceToolResult("run_command", args, res); saved != 0 || fb || got["structured"].(Map)["stdout"] != big {
		t.Fatal("reducers off changed the result")
	}
	g := &Gateway{Cfg: Config{ToolOutputReducers: toolReducerNames}}
	got, saved, fb := g.reduceToolResult("run_command", args, res)
	s := got["structured"].(Map)
	info, _ := s["output_reduced"].(Map)
	if saved <= 0 || fb || info == nil || info["note"] != reduceNote || info["lines_before"] != 61 ||
		!strings.Contains(s["stdout"].(string), "Error 1") || s["exit_code"] != 2 {
		t.Fatalf("reduced result: saved %d %v", saved, s)
	}
	// The original result (kept for artifacts and events) is never changed in place.
	if orig := res["structured"].(Map); orig["stdout"] != big || orig["output_reduced"] != nil {
		t.Fatal("original result changed")
	}
	// A tool that is never reduced passes through.
	if _, saved, _ := g.reduceToolResult("git_diff", Map{}, res); saved != 0 {
		t.Fatal("git_diff reduced")
	}
}

func TestAgentRunReducesToolOutput(t *testing.T) {
	ae, f, sn, owner, _, pid := sandboxToolsSetup(t, "all", workspaceRecord(), func(c *Config) {
		c.ToolOutputReducers = toolReducerNames
	})
	lines := []string{"## main", " M src/app.py"}
	for i := 0; i < 120; i++ {
		lines = append(lines, fmt.Sprintf("?? build/gen_%03d.py", i))
	}
	status := strings.Join(lines, "\n") + "\n"
	sn.mu.Lock()
	manifest := sn.manifest
	sn.mu.Unlock()
	sn.set(func(body Map) Map { return honestToolAnswer(body, status, manifest) })

	newScript(f, callTools(toolCallOf("git_status", Map{})), func(b Map) []Map {
		c := toolMessage(t, b)
		res, _ := c["result"].(map[string]any)
		out, _ := res["stdout"].(string)
		info, _ := res["output_reduced"].(map[string]any)
		if c["untrusted"] != true || info == nil || out != "## main\n M src/app.py\n?? build/ (120 untracked files below this folder)\n" {
			t.Errorf("model read: %v", c)
		}
		return answer("seen")
	})
	id := startRun(t, ae, owner, runBody(pid, "git_status"))
	run := waitRun(t, ae, owner, id)
	if run["state"] != agentCompleted || run["reduced_tool_bytes"] == nil || run["reduced_tool_bytes"].(float64) <= 0 {
		t.Fatalf("run: %v", run)
	}
	var done map[string]any
	for _, ev := range openEvents(t, ae, owner, id, "").all(t) {
		if ev.typ == "tool.completed" {
			done, _ = ev.data["payload"].(map[string]any)
		}
	}
	if done == nil || done["reduced_bytes"] != run["reduced_tool_bytes"] || done["reduce_fallback"] != nil {
		t.Fatalf("tool.completed: %v", done)
	}
	// B4: the saving reaches the owner key's own ledger (GET /v1/usage) with its token estimate.
	u := mustStatus(t, ae.call("GET", "/v1/usage", owner, nil), 200, "usage")
	if u.json["tool_output_bytes_saved"] != run["reduced_tool_bytes"] ||
		u.json["tool_output_tokens_saved_est"] != float64(toolSavedTokens(int64(run["reduced_tool_bytes"].(float64)))) {
		t.Fatalf("usage ledger: %s", u.text)
	}
}

// FuzzToolReducers: on any input, every reducer must not panic, must never grow the text, and must only drop lines:
// each output line is an input line, a gateway marker, a clipped input line, or a git status fold line (it never
// invents tool text, CWE-345).
func FuzzToolReducers(f *testing.F) {
	for _, seed := range []string{
		"=== RUN   TestA\n    a_test.go:1: x\n--- PASS: TestA (0.00s)\nFAIL\tm\t0.1s",
		"tests/t.py::test_a PASSED [ 50%]\n=== FAILURES ===\nE   assert 1 == 2\n=== 1 failed in 0.1s ===",
		"## main\n?? a/b/c.txt\n?? a/b/d.txt\n M x.go\nUU y.go",
		"not ok 1 - x\n  ---\n  error: boom\n  ...\nok 2 - y\n  ---\n  ...\nTraceback (most recent call last):\n  File \"x\"\nKeyError: 1",
		"\r\n\r\n" + strings.Repeat("x", 600) + "\nerror: \xff",
	} {
		f.Add(seed)
	}
	on := func(string) bool { return true }
	f.Fuzz(func(t *testing.T, in string) {
		if len(in) > 64<<10 {
			return
		}
		text := strings.Repeat(in+"\n", 1+reduceMinLines/(1+strings.Count(in, "\n")))
		inLines := map[string]bool{}
		for _, l := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
			inLines[l] = true
		}
		for _, kind := range []string{reducerGoTest, reducerPytest, reducerGitStatus, reducerBuildLog, ""} {
			r := reduceStream(kind, on, text)
			if !r.changed {
				if r.text != text {
					t.Fatalf("%s: unchanged result differs", kind)
				}
				continue
			}
			if len(r.text) >= len(text) {
				t.Fatalf("%s: grew %d -> %d", kind, len(text), len(r.text))
			}
			for _, l := range strings.Split(r.text, "\n") {
				ok := inLines[l] || isOmitMarker(l) || strings.Contains(l, " [... ") ||
					(strings.HasPrefix(l, "?? ") && strings.HasSuffix(l, " untracked files below this folder)"))
				if !ok {
					t.Fatalf("%s: invented line %q", kind, l)
				}
			}
		}
	})
}
