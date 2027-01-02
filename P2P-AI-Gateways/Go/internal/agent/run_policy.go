package agent

// run_policy.go — pure request allow-list and event-cursor helpers extracted
// from gateway/agent_runs_api.go (`PRC-F-28d`).
//
// Security controls:
//   - Allow-listed fields only (CWE-20, OWASP API3): unknown keys in
//     POST /v1/agents/runs and inline chat tool runs fail closed.
//   - Bounded event cursor (CWE-400): Last-Event-ID / ?after= accepts integers
//     strictly within [0, maxEvents].
//
// Dependencies: Go standard library only.

import "strconv"

var allowedRunBodyKeys = map[string]bool{
	"project_id":          true,
	"model":               true,
	"messages":            true,
	"tools":               true,
	"bundle":              true,
	"max_steps":           true,
	"max_tool_calls":      true,
	"timeout_s":           true,
	"approval_timeout_s":  true,
	"keep_artifacts":      true,
	"temperature":         true,
	"max_tokens":          true,
	"context":             true,
	"os":                  true,
	"model_engine":        true,
	"licence":             true,
	"connectors":          true,
	"connector_trust":     true,
	"connector_approvals": true,
	"max_connector_calls": true,
	"parent_run":          true,
	"tool_shares":         true,
	"tools_run_on":        true,
}

// AllowedRunBodyKey reports whether key is accepted in an agent run request body.
func AllowedRunBodyKey(key string) bool {
	return allowedRunBodyKeys[key]
}

// ParseEventCursor parses Last-Event-ID (preferred) or ?after= into a cursor
// within [0, maxEvents]. Empty inputs return (0, true).
func ParseEventCursor(lastEventID, afterQuery string, maxEvents int) (int, bool) {
	src := lastEventID
	if src == "" {
		src = afterQuery
	}
	if src == "" {
		return 0, true
	}
	if maxEvents < 0 {
		return 0, false
	}
	n, err := strconv.Atoi(src)
	if err != nil || n < 0 || n > maxEvents {
		return 0, false
	}
	return n, true
}
