package gateway

// tool_output_reducers_corpus_test.go -- the keep-or-drop gate for the tool-output reducers (B3).
//
// What it checks: on a corpus of REAL tool output (testdata/reducers, captured by scripts/tool_reducer_bench.py
// capture from go test, pytest, unittest, cargo, npm/node:test, make+gcc, git status and a log-writing program),
// with every reducer on:
//   - every hand-labelled failure line (manifest must_keep) is still in the reduced output (100% kept),
//   - the fail-safe never had to step in, and no tool message grows,
//   - the model-visible tool messages (the JSON agentToolContent builds) need at least 20% fewer tokens in total,
//     counted with the gateway's own estimate (EstimateTokens, bytes/4). scripts/tool_reducer_bench.py tokens
//     counts the same messages with a real BPE tokenizer (o200k_base) from the report this test writes when
//     P2P_REDUCER_REPORT=<dir> is set.
//
// SECURITY: the corpus is test data read from the repository; the report directory is only written when a
// developer names it, with fixture names that come from the manifest and are checked against a fixed pattern
// (no path traversal, CWE-22).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// reducerMinSaving is the gate: the reducers stay only if they save at least this share of the tokens.
const reducerMinSaving = 0.20

var corpusNameRe = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

type reducerFixture struct {
	Name     string   `json:"name"`
	Tool     string   `json:"tool"`
	Args     Map      `json:"args"`
	ExitCode int      `json:"exit_code"`
	MustKeep []string `json:"must_keep"`
}

// corpusToolResult builds the tool result the gateway would get for a fixture, shaped like sandboxToolView's
// (same fields, fixed ids), so the measured message is the one a model would read.
func corpusToolResult(fx reducerFixture, stdout, stderr string) Map {
	status := "succeeded"
	if fx.ExitCode != 0 {
		status = "failed"
	}
	toolkit := "exec-sandbox"
	if strings.HasPrefix(fx.Tool, "git_") {
		toolkit = "git"
	}
	s := Map{"job_id": "job-corpus-0001", "status": status, "runner_version": "1.0.0", "exit_code": fx.ExitCode,
		"timed_out": false, "duration_ms": 1234, "stdout": stdout, "stderr": stderr, "stdout_bytes": len(stdout),
		"stderr_bytes": len(stderr), "truncated": false,
		"workspace": Map{"workspace_id": "ws-corpus", "files": 42, "bytes": 123456, "matches_copy_version": true,
			"manifest_sha256": strings.Repeat("ab", 32)}}
	if fx.Tool == "run_tests" {
		fw, _ := fx.Args["framework"].(string)
		if tests := parseTestOutput(fw, stdout, stderr); tests != nil {
			s["tests"] = tests
		}
	}
	return Map{"object": "workspace.tool_result", "project_id": "prj-corpus", "tool": fx.Tool, "toolkit": toolkit,
		"peer_id": "peer-corpus", "peer": "node-1", "base_version": 1, "is_error": status != "succeeded",
		"untrusted": true, "verification": "self_reported", "structured": s}
}

// corpusMessage is agentToolContent's JSON without its size cap, so a result too large for the cap is still
// measured at its real size.
func corpusMessage(t *testing.T, name string, res Map) string {
	t.Helper()
	isErr, _ := res["is_error"].(bool)
	b, err := json.Marshal(Map{"tool": name, "is_error": isErr, "untrusted": true, "result": res["structured"]})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestToolReducerCorpus(t *testing.T) {
	dir := filepath.Join("testdata", "reducers")
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var man struct {
		Fixtures []reducerFixture `json:"fixtures"`
	}
	if err := json.Unmarshal(raw, &man); err != nil || len(man.Fixtures) < 10 {
		t.Fatalf("manifest: %v (%d fixtures)", err, len(man.Fixtures))
	}
	report := os.Getenv("P2P_REDUCER_REPORT")
	if report != "" {
		if err := os.MkdirAll(report, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	g := &Gateway{Cfg: Config{ToolOutputReducers: toolReducerNames}}
	var totalBefore, totalAfter, fitNow int
	var rows []Map
	for _, fx := range man.Fixtures {
		if !corpusNameRe.MatchString(fx.Name) {
			t.Fatalf("fixture name %q", fx.Name)
		}
		out, err1 := os.ReadFile(filepath.Join(dir, fx.Name+".stdout"))
		errOut, err2 := os.ReadFile(filepath.Join(dir, fx.Name+".stderr"))
		if err1 != nil || err2 != nil {
			t.Fatalf("%s: %v %v", fx.Name, err1, err2)
		}
		res := corpusToolResult(fx, string(out), string(errOut))
		shown, saved, fellBack := g.reduceToolResult(fx.Tool, fx.Args, res)
		before, after := corpusMessage(t, fx.Tool, res), corpusMessage(t, fx.Tool, shown)
		s, _ := shown["structured"].(Map)
		so, _ := s["stdout"].(string)
		se, _ := s["stderr"].(string)
		var missing []string
		for _, m := range fx.MustKeep {
			if !strings.Contains(so+"\n"+se, m) {
				missing = append(missing, m)
			}
		}
		if len(missing) > 0 {
			t.Errorf("%s: failure lines lost: %q", fx.Name, missing)
		}
		if fellBack {
			t.Errorf("%s: the fail-safe sent the original back (a reducer dropped a failure line)", fx.Name)
		}
		if len(after) > len(before) || (saved > 0) != (len(after) < len(before)) {
			t.Errorf("%s: message grew or saved bytes wrong: %d -> %d (saved %d)", fx.Name, len(before), len(after), saved)
		}
		eb, ea := EstimateTokens(before), EstimateTokens(after)
		totalBefore, totalAfter = totalBefore+eb, totalAfter+ea
		if len(before) > agentMaxToolResultBytes && len(after) <= agentMaxToolResultBytes {
			fitNow++
		}
		info, _ := s["output_reduced"].(Map)
		rows = append(rows, Map{"name": fx.Name, "tool": fx.Tool, "bytes_before": len(before), "bytes_after": len(after),
			"est_tokens_before": eb, "est_tokens_after": ea, "reduced_by": info["by"], "missing": missing,
			"over_cap_before": len(before) > agentMaxToolResultBytes, "over_cap_after": len(after) > agentMaxToolResultBytes})
		t.Logf("%-26s %6d -> %6d est. tokens (%5.1f%% saved) by %v", fx.Name, eb, ea, 100*(1-float64(ea)/float64(eb)), info["by"])
		if report != "" {
			for suffix, body := range map[string]string{".before.json": before, ".after.json": after} {
				if err := os.WriteFile(filepath.Join(report, fx.Name+suffix), []byte(body), 0o640); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	saving := 1 - float64(totalAfter)/float64(totalBefore)
	t.Logf("TOTAL %d -> %d est. tokens: %.1f%% saved; %d results over the %d-byte cap now fit", totalBefore, totalAfter,
		100*saving, fitNow, agentMaxToolResultBytes)
	if saving < reducerMinSaving {
		t.Errorf("gate missed: %.1f%% saved, want at least %.0f%%", 100*saving, 100*reducerMinSaving)
	}
	if report != "" {
		b, _ := json.MarshalIndent(Map{"fixtures": rows, "total_est_before": totalBefore, "total_est_after": totalAfter,
			"saving_est": saving, "now_fit_cap": fitNow, "min_saving": reducerMinSaving}, "", "  ")
		if err := os.WriteFile(filepath.Join(report, "summary.json"), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
}
