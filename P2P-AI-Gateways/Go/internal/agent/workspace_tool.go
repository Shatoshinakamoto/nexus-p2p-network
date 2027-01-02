package agent

// workspace_tool.go -- the gateway's description of one tool, shared by the agent-run helpers in this package.
// (Moved from node_workspace_tools.go by ADR-051 R-3 step 6, 2026-12-12; fields were already exported; no behaviour change.)
// Purpose: internal/agent is the lowest-trust-reachable part of the agent code (model-written arguments are parsed here), so it
// holds only pure functions over this record and never touches Server, Registry or a node.
// Security controls: the checks that run over model-written tool arguments live beside it: CWE-20 / NIST SI-10 (agent_args.go),
// CWE-863 (approve_guard.go). Dependencies: standard library only.

// Map is the loose JSON object type (same shape as gateway.Map).
type Map = map[string]any

// ToolKindSandbox tools run through the sandbox runner (mirrors gateway toolKindSandbox).
const ToolKindSandbox = "sandbox"

// WorkspaceTool is the gateway's own description of one tool (moved from package gateway by ADR-051 R-3 step 6; fields were already exported).
type WorkspaceTool struct {
	Name    string
	Toolkit string // toolkit that provides it, e.g. "fs-workspace"
	Kind    string // toolKindHost or toolKindSandbox: which runner runs it
	Write   bool   // changes the workspace: needs the editor role
	// Exec runs code (in the sandbox runner): needs the editor role, and GATEWAY_EXEC must let
	// the caller's key run code (all, or admin for an admin key).
	Exec bool
	// ExecFixed marks an Exec tool that runs one fixed, read-only program chosen by the gateway
	// (git status, diff and log), never code or arguments chosen by the caller. The exec policy
	// and the role still apply; the registry names its access class "read" (ADR-019).
	ExecFixed bool
	// Net marks a tool that reaches the public internet through a node's web runner (net_tools.go):
	// the operator's GATEWAY_NET_TOOLS must allow the caller's key, and in agent runs a host that
	// is not on the operator's list waits for the owner's approval. Access class "net".
	Net bool
	// PathArgs names the arguments holding workspace-relative paths; RootOK those that may
	// be "" (the workspace itself).
	PathArgs []string
	RootOK   map[string]bool
	// Desc and Params describe the tool to a model in agent runs (agent_runs_exec.go): the
	// toolkit's description and JSON schema (toolkits/fs-workspace/tools.mjs on the node).
	Desc   string
	Params Map
	// Conn, ConnTool and ConnRead describe a connector tool (Kind toolKindConnector, connector_tools.go): the
	// connector id, the remote tool's own name and whether it is a read tool (operator list + readOnlyHint).
	// Connector tools are built per run from the key holder's sign-in; they are never in WorkspaceTools.
	Conn     string
	ConnTool string
	ConnRead bool
	// Peer, PeerTool and PeerLevel describe a shared tool (Kind toolKindPeer, tool_share.go): the share id
	// (shr_...), the "<server>__<tool>" name on the sharer's machine and its declared level
	// (readonly|write|destructive). Built per run from tool_shares; never in WorkspaceTools.
	Peer      string
	PeerTool  string
	PeerLevel string
	// PeerOwn: the run's own key opened the share, so the tool runs on the caller's computer (tool_route.go).
	PeerOwn bool
}
