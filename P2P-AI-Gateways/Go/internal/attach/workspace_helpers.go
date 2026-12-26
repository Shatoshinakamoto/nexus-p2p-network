// workspace_helpers.go -- pure workspace copy-slot, backend normalization, and node error-code helpers
// (moved from package gateway node_workspace.go by ADR-051 R-3, PRC-F-28b, 2026-12-25;
// no behaviour change).
//
// Security controls:
//   - CWE-209: NodeFailure maps untrusted node error records to an allow-listed fixed code or "node_error".
//
// Dependencies: Go standard library and leaf internal/flow.
package attach

import "github.com/p2p-network-gpu/p2p-ai-gateway/internal/flow"

// SyncErrorCodes are the node error codes shown to users; anything else is "node_error".
var SyncErrorCodes = map[string]bool{
	"invalid_argument":    true,
	"resource_exhausted":  true,
	"permission_denied":   true,
	"data_loss":           true,
	"unavailable":         true,
	"aborted":             true,
	"internal":            true,
	"not_found":           true,
	"failed_precondition": true,
}

// NodeWorkspaceID is the workspace id a project gets on every node (stable across copies).
func NodeWorkspaceID(projectID string) string { return "prj-" + projectID }

// CopyKey is the slot of project pid's copy for osName in workspaceSyncState.
func CopyKey(pid, osName string) string {
	if osName == "" {
		return pid
	}
	return pid + "/" + osName
}

// LinuxBackendName maps a runner's reported backend to its linux.backends name.
func LinuxBackendName(reported string) string {
	if reported == flow.BackendLinuxNative || reported == flow.BackendCodexLinux {
		return reported
	}
	return flow.BackendContainer
}

// NodeFailure returns "" when a node result reports success, else its error code when the
// code is on the fixed list, else "node_error" (CWE-209).
func NodeFailure(res map[string]any) string {
	if okv, _ := res["ok"].(bool); okv {
		return ""
	}
	e, _ := res["error"].(map[string]any)
	code, _ := e["code"].(string)
	if !SyncErrorCodes[code] {
		code = "node_error"
	}
	return code
}
