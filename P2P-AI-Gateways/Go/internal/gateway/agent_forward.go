package gateway

// agent_forward.go -- forwarding aliases and wrappers for the agent-run helpers that moved to internal/agent (ADR-051 R-3 step 6,
// PRC-F-28d, 2026-12-12). No logic lives here: it keeps every gateway file and test unchanged. The logic, its comments and its
// security notes are in internal/agent.

import "github.com/p2p-network-gpu/p2p-ai-gateway/internal/agent"

type (
	argProblem = agent.ArgProblem
)

const (
	agentMaxRepairs = agent.AgentMaxRepairs
	agentEnvMarker  = agent.AgentEnvMarker
)

func schemaProps(params Map) Map                               { return agent.SchemaProps(params) }
func schemaRequired(params Map) []string                       { return agent.SchemaRequired(params) }
func agentCleanArgs(t workspaceTool, args Map) (Map, []string) { return agent.AgentCleanArgs(t, args) }
func agentCheckArgs(t workspaceTool, args Map) *argProblem     { return agent.AgentCheckArgs(t, args) }
func toolSignature(t workspaceTool) string                     { return agent.ToolSignature(t) }
func agentArgHint(t workspaceTool, p *argProblem) Map          { return agent.AgentArgHint(t, p) }
func repairFormat(t workspaceTool) Map                         { return agent.RepairFormat(t) }
func isArgRefusal(content string) bool                         { return agent.IsArgRefusal(content) }
func agentEnvironmentNote(here string, others []string) string {
	return agent.AgentEnvironmentNote(here, others)
}
func hasEnvironmentNote(msgs []Map) bool  { return agent.HasEnvironmentNote(msgs) }
func runsCode(tools []workspaceTool) bool { return agent.RunsCode(tools) }
func environmentSummary(here string, others []string) Map {
	return agent.EnvironmentSummary(here, others)
}
func textToolCalls(text string, allowed map[string]workspaceTool) []any {
	return agent.TextToolCalls(text, allowed)
}
