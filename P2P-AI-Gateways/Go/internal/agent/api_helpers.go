package agent

// api_helpers.go -- pure agent-run request parsing and OS baseline view helpers
// (moved from package gateway agent_runs_api.go by ADR-051 R-3, PRC-F-28d, 2026-12-25; no
// behaviour change).
//
// Dependencies: standard library only.

import (
	"encoding/json"
	"fmt"
	"math"
)

// WholeIn reads an optional whole-number JSON field in [lo, hi], returning def when absent.
func WholeIn(body map[string]any, key string, lo, hi, def int) (int, bool) {
	v, present := body[key]
	if !present {
		return def, true
	}
	f, isNum := v.(float64)
	if !isNum || f != math.Trunc(f) || f < float64(lo) || f > float64(hi) {
		return 0, false
	}
	return int(f), true
}

// ValidateMessages validates a run's starting conversation and returns a clean copy.
// Only roles system/user/assistant with string content and no extra fields are allowed; at least
// one user message is required (CWE-20, CWE-400).
func ValidateMessages(v any, maxCount, maxBytes int) ([]map[string]any, string) {
	l, isList := v.([]any)
	if !isList || len(l) == 0 || len(l) > maxCount {
		return nil, fmt.Sprintf("messages must be a list of 1 to %d messages", maxCount)
	}
	if b, err := json.Marshal(l); err != nil || len(b) > maxBytes {
		return nil, fmt.Sprintf("messages must be at most %d bytes", maxBytes)
	}
	out := make([]map[string]any, 0, len(l))
	user := false
	for _, x := range l {
		m, isObj := x.(map[string]any)
		if !isObj {
			return nil, "each message must be an object"
		}
		for key := range m {
			if key != "role" && key != "content" {
				return nil, "messages may only have role and content"
			}
		}
		role, _ := m["role"].(string)
		content, isStr := m["content"].(string)
		if (role != "system" && role != "user" && role != "assistant") || !isStr {
			return nil, "each message needs a role (system, user or assistant) and string content"
		}
		user = user || role == "user"
		out = append(out, map[string]any{"role": role, "content": content})
	}
	if !user {
		return nil, "messages need at least one user message"
	}
	return out, ""
}

// OSBaseline returns the baseline note shown in a run's view when the tested OS differs from the
// requested OS (currently macOS runs on Linux as a labelled baseline).
func OSBaseline(requested, macOS, linux string) map[string]any {
	if requested != macOS {
		return nil
	}
	return map[string]any{
		"tested_on":           linux,
		"requested":           macOS,
		"requested_os_tested": false,
		"reason":              "no_macos_environment",
	}
}
