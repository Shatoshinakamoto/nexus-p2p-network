package agent

// approval_timing.go -- ADR-051 R-3 leaf slice extracted from gateway/agent_runs_approvals.go (PRC-F-28d).
//
// Purpose: pure approval wait-time bounding and API view construction preserving connector
// access-class isolation (ADR-058 s2.5, OWASP LLM06).
// Dependencies: standard library only.

// DefaultApprovalS returns how long a write call waits for owner approval: at most half of the
// run's time limit, clamped to [minS, maxS], so an unanswered prompt gives the model its timeout
// refusal instead of always killing the whole run.
func DefaultApprovalS(runTimeoutS, minS, maxS int) int {
	return max(minS, min(maxS, runTimeoutS/2))
}

// ApprovalViewInput holds the fields needed to render one pending approval API view.
type ApprovalViewInput struct {
	RunID         string
	ID            string
	Step          int
	Call          int
	Tool          string
	AccessClass   string
	Args          map[string]any
	ArgsSHA       string
	CreatedAtUnix int64
	ExpiresAtUnix int64
	Connector     string
	ConnectorName string
	RemoteTool    string
	ConnAccess    string
}

// BuildApprovalView renders the JSON object for GET/POST /v1/agents/runs/{id}/approvals.
//
// SECURITY: connector calls always show access "connector" (never "read" or "write") so auto-
// approve policies for workspace writes can never approve external-account connector calls.
func BuildApprovalView(in ApprovalViewInput) map[string]any {
	m := map[string]any{
		"object":           "agent.run.approval",
		"id":               in.ID,
		"run_id":           in.RunID,
		"step":             in.Step,
		"call":             in.Call,
		"tool":             in.Tool,
		"access":           in.AccessClass,
		"arguments":        in.Args,
		"arguments_sha256": in.ArgsSHA,
		"created_at":       in.CreatedAtUnix,
		"expires_at":       in.ExpiresAtUnix,
		"state":            "pending",
	}
	if in.Connector != "" {
		m["access"] = "connector"
		m["connector"] = in.Connector
		m["connector_name"] = in.ConnectorName
		m["remote_tool"] = in.RemoteTool
		m["connector_access"] = in.ConnAccess
	}
	return m
}
