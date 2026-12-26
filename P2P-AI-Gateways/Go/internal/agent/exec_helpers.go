package agent

// exec_helpers.go -- pure tool-result framing, error envelopes, and test-filename matching
// (moved from package gateway agent_runs_exec.go by ADR-051 R-3, PRC-F-28d, 2026-12-25; no
// behaviour change).
//
// Dependencies: standard library only.

import (
	"encoding/json"
	"strings"
)

// ToolContent wraps a tool result for the model and reports its encoded byte size and whether it
// exceeded maxBytes. Results are always marked untrusted (OWASP LLM01) and bounded (CWE-400).
func ToolContent(name string, res map[string]any, maxBytes int) (string, int, bool) {
	isErr, _ := res["is_error"].(bool)
	out := map[string]any{"tool": name, "is_error": isErr, "untrusted": true}
	if s, ok := res["structured"].(map[string]any); ok {
		out["result"] = s
	} else {
		out["result"], _ = res["text"].(string)
	}
	b, err := json.Marshal(out)
	if err != nil || len(b) > maxBytes {
		return ToolError(name, "result_too_large",
			"the result is too large; ask for less, for example with a smaller length, max_chars, max_entries or max_results"), len(b), true
	}
	return string(b), len(b), false
}

// TestFileName reports whether a project path names a test file by usual conventions: test_*.py,
// *_test.py, conftest.py, *_test.go, *.test.* and *.spec.* (JS/TS).
func TestFileName(p string) bool {
	base := strings.ToLower(p[strings.LastIndex(p, "/")+1:])
	switch {
	case strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py"), strings.HasSuffix(base, "_test.py"),
		base == "conftest.py", strings.HasSuffix(base, "_test.go"):
		return true
	}
	for _, mid := range []string{".test.", ".spec."} {
		if i := strings.Index(base, mid); i > 0 {
			switch base[i+len(mid):] {
			case "js", "jsx", "ts", "tsx", "mjs", "cjs":
				return true
			}
		}
	}
	return false
}

// ToolError encodes an untrusted error tool message envelope.
func ToolError(name, code, msg string) string {
	b, _ := json.Marshal(map[string]any{
		"tool":      name,
		"is_error":  true,
		"untrusted": true,
		"error":     map[string]any{"code": code, "message": msg},
	})
	return string(b)
}

// ToolErrorHint encodes an untrusted error tool message envelope with a schema hint.
func ToolErrorHint(name, code, msg string, hint map[string]any) string {
	b, _ := json.Marshal(map[string]any{
		"tool":      name,
		"is_error":  true,
		"untrusted": true,
		"error":     map[string]any{"code": code, "message": msg, "hint": hint},
	})
	return string(b)
}

// RecordRunEngine tracks which inference engine served a run ("nexus-proxy", "ollama", or
// "mixed"); other values leave prev unchanged.
func RecordRunEngine(prev, got string) string {
	switch got {
	case "nexus-proxy", "ollama":
	default:
		return prev
	}
	if prev == "" || prev == got {
		return got
	}
	return "mixed"
}
