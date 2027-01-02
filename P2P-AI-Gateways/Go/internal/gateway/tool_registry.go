package gateway

// tool_registry.go -- the toolkit registry as the gateway sees it (ADR-019, slice T1; the
// manifests live in deploy/toolkits/<name>.json and are described in docs/files/mcp-toolkits.md).
//
//	GET /v1/toolkits   every toolkit the gateway knows: kind, version, and its tools with their
//	                   access class and approval rule (any API key)
//
// How it works: the gateway's tool table (workspaceTools, node_workspace_tools.go) is the one
// place that decides a tool's kind and access class. This file adds three things around it:
//   - the "gateway" tool kind: tools that run inside the gateway process and touch no node (the
//     context pool of ADR-020 is the first toolkit of this kind), with one runner that dispatches
//     to a handler per tool and puts the answer into the tool-result shape of node tools;
//   - the set of tool kinds a model may call in agent runs and MCP sessions (modelToolKinds):
//     host tools and gateway tools. Sandbox tools are added where an approval path exists: agent
//     runs (runToolKinds) and MCP exec sessions (mcp_exec_approvals.go, GATEWAY_MCP_EXEC);
//   - the registry view (/v1/toolkits) and registerGatewayToolkit, with which a gateway-side
//     toolkit adds its tools and handlers from its own file at init time.
//
// TestToolkitRegistryMatchesTable (tool_registry_test.go) checks that every toolkit in the table
// has a manifest with the same kind, version and tool access classes, so the registry and the
// gateway cannot drift apart.
//
// Inputs / trust boundaries: /v1/toolkits is read by API clients (authenticated, any role); its
// content is static gateway data (tool names, descriptions, argument schemas), never node data.
// A gateway tool's arguments come from a model or a client and are untrusted: parseToolRequest
// bounded and path-checked them, and the handler validates them again.
//
// SECURITY controls:
//   - Deny by default: a model may call a tool kind only when it is in modelToolKinds; a gateway
//     tool without a handler is refused with 501 (NIST AC-3, AC-6, CWE-862).
//   - Gateway tools are read-only except the task-board toolkit (T8): a gateway write tool has
//     Write set, so the tool route, MCP and agent runs require the editor role and, in runs, the
//     approval path for it like any write tool (OWASP LLM06).
//   - A tool's access class comes from the gateway's table, never from a node or a client
//     (CWE-863).
//   - A handler runs under the call's deadline and the caller's context (CWE-400); its answer is
//     normalized to the tool-result shape with untrusted: true (OWASP LLM01).
//   - Registration happens at init time only (a fixed, versioned set, OWASP ASVS V1.14); a
//     duplicate name, a write tool or a missing handler is a programming error that stops the
//     gateway at start instead of leaving a tool half-registered.
//
// Dependencies: Go standard library only.

import (
	"context"
	"net/http"
	"sort"
)

// toolKindGateway tools run in the gateway process and touch no node (ADR-019).
const toolKindGateway = "gateway"

// modelToolKinds are the tool kinds a model may call in agent runs and MCP sessions: host tools
// (read tools run at once, write tools behind approvals) and gateway tools (read only). Sandbox
// tools are not in this set: agent runs add them (runToolKinds) and so do MCP exec sessions
// (mcpSessionTool), both with a per-call approval for tools that run caller-chosen code (ADR-019 T4).
var modelToolKinds = map[string]bool{toolKindHost: true, toolKindGateway: true}

// modelToolKindOK reports whether a model may call tools of this kind in an MCP session.
func modelToolKindOK(kind string) bool { return modelToolKinds[kind] }

// runToolKinds are the kinds an agent run may use: the kinds of modelToolKinds plus sandbox
// tools, which have their own policy there (runToolAllowed): GATEWAY_EXEC for the key, the
// editor role, and a per-call approval for every tool that runs caller-chosen code. MCP sessions
// have no approval path, so they stay on modelToolKinds.
// Connector tools (ADR-058 CN2, connector_tools.go) are run-only too: every write and, by the key's choice, the
// first read of each connector or every read waits for the owner (agentConnectorCall).
var runToolKinds = map[string]bool{toolKindHost: true, toolKindGateway: true, toolKindSandbox: true, toolKindConnector: true}

// runToolKindOK reports whether an agent run may use tools of this kind.
func runToolKindOK(kind string) bool { return runToolKinds[kind] }

// toolNeedsApproval reports whether every call of t waits for the run owner's decision: write
// tools and tools that run code chosen by the caller (the fixed read-only git tools do not).
func toolNeedsApproval(t workspaceTool) bool { return toolApproval(t) == "required" }

// toolkitVersions is the version of each toolkit in the table, as the registry manifest and
// /v1/toolkits report it. The host toolkit's version is the one the Go node ships
// (P2P-AI-Nodes/Go/internal/node/toolkits.go); gateway toolkits add theirs when they register.
var toolkitVersions = map[string]string{"fs-workspace": "1.4.0"}

// gatewayToolHandler runs one gateway tool for a checked call. It returns the structured
// result (shown to the caller as untrusted data), whether the tool ran but failed (then result
// carries {"error": {"code", "message"}}), or a gateway error that refuses the call (as for a
// node tool: a fixed code, no internals).
//
// Preconditions: c.args passed parseToolRequest, c.pr is the project the caller may read (the
// route or run checked the role), c.keyID is the caller's key and c.need the trust level the
// handler's own model or embedding calls must honour (never lower).
// gatewayWriteToolkits are the gateway toolkits reviewed to hold write tools.
var gatewayWriteToolkits = map[string]bool{"task-board": true, "project-memory": true, spaceToolkit: true}

// gatewayToolNeeds names the node tools a gateway tool calls (edit_tools.go): the tool list shows it as available only
// when the copy's node offers them.
var gatewayToolNeeds = map[string][]string{}

type gatewayToolHandler func(g *Gateway, c *toolCall) (result Map, isError bool, e *apiErr)

// gatewayToolHandlers maps a gateway tool name to its handler (filled by registerGatewayToolkit).
var gatewayToolHandlers = map[string]gatewayToolHandler{}

// toolkitGates says, per toolkit, whether this gateway offers it (a feature switch such as
// GATEWAY_CONTEXT_POOL). The table is filled at init for every gateway in the process, so a
// toolkit with a gate is listed, run and offered to models only where its gate says yes. A
// toolkit without a gate is always on.
var toolkitGates = map[string]func(*Gateway) bool{}

// toolOffered reports whether this gateway offers tool t (its toolkit's gate, if any).
//
// SECURITY: deny by default for a feature that is switched off: such a tool is not listed, cannot
// be named in a run or MCP session, and is refused if called (NIST AC-3, CM-7).
func (g *Gateway) toolOffered(t workspaceTool) bool {
	gate := toolkitGates[t.Toolkit]
	return gate == nil || gate(g)
}

func init() {
	// The one runner of the kind; execWorkspaceTool picks it by c.tool.Kind.
	toolRunners[toolKindGateway] = runGatewayTool
}

// toolAccessClass is a tool's access class as the registry names it: "read", "write", "exec"
// (a tool that runs code in the sandbox runner, ADR-019 T2) or "net" (a tool that reaches the
// public internet through a node's web runner). A tool that both writes and runs code is "exec",
// the stricter class.
func toolAccessClass(t workspaceTool) string {
	switch {
	case t.Kind == toolKindConnector:
		return "connector" // calls a remote service with the key holder's sign-in (connector_tools.go)
	case t.Kind == toolKindPeer:
		return "peer" // runs on another project member's computer through a tool share (tool_share.go)
	case t.Net:
		return "net" // reaches the public internet through a node's web runner (net_tools.go)
	case t.Exec && !t.ExecFixed:
		return "exec"
	case t.Write:
		return "write"
	}
	return "read"
}

// toolApproval is the approval rule of a tool in agent runs: "auto" for read tools, "required"
// for write tools (agent_runs_exec.go awaits an approval of the run's key), "new_host" for
// internet tools (the first request of a run to a host the operator did not list waits) and
// "new_host_or_input" for web_browse (also every call that types text or chooses an option).
func toolApproval(t workspaceTool) string {
	// SECURITY: a connector tool acts with the key holder's own account at a remote service (ADR-058 s2.5).
	if t.Kind == toolKindPeer {
		// SECURITY: shared write/destructive tools wait for the run owner; every call also passes the sharer's rules.
		if t.PeerLevel == "readonly" {
			return "sharer"
		}
		return "required"
	}
	if t.Kind == toolKindConnector {
		if t.ConnRead {
			return "first_read" // reads_once; every_call asks for every read too
		}
		return "required"
	}
	// SECURITY: running code needs an approval like a write does (fail closed, ADR-019).
	if t.Write || (t.Exec && !t.ExecFixed) {
		return "required"
	}
	// SECURITY: typed text goes to the site on any host, so web_browse also asks for it
	// (net_browse.go netBrowseInput; the exfiltration rule of the design).
	if t.Name == webBrowseTool.Name {
		return "new_host_or_input"
	}
	// SECURITY: an internet tool asks once per host and run, unless the operator listed the host
	// (GATEWAY_NET_ALLOWED_HOSTS; agent_runs_exec.go, the exfiltration rule of the design).
	if t.Net {
		return "new_host"
	}
	return "auto"
}

// snapshotBookkeeping names the write tools that change no file of the workspace: saving and
// dropping a snapshot. They need the same role and approval as every write tool, but a run that
// only called them changed nothing (agent_runs_exec.go counts changes for Autopilot).
var snapshotBookkeeping = map[string]bool{"workspace_snapshot": true, "workspace_snapshot_drop": true}

// toolChangesFiles reports whether a successful call of t may have changed files of the workspace.
func toolChangesFiles(t workspaceTool) bool { return t.Write && !snapshotBookkeeping[t.Name] }

// registerGatewayToolkit adds a toolkit of the gateway kind to the tool table: every tool gets
// the toolkit name and kind set, and its handler. Call it from init() of the toolkit's file.
//
// Parameters: name (the registry name, platWordRe) and version (platVersionRe); tools, the
// table entries with Name, Desc, Params and any PathArgs; handlers, one per tool name.
//
// SECURITY: panics (at start, before any request is served) on an invalid name, a duplicate
// tool, a write tool or a missing handler, so the table is either whole or the gateway does
// not start (fail closed, CWE-636).
func registerGatewayToolkit(name, version string, tools []workspaceTool, handlers map[string]gatewayToolHandler) {
	if !platWordRe.MatchString(name) || !platVersionRe.MatchString(version) {
		panic("tool registry: invalid toolkit name or version")
	}
	if len(tools) == 0 || len(tools) != len(handlers) {
		panic("tool registry: a gateway toolkit needs one handler per tool")
	}
	for _, t := range tools {
		if !toolNameRe.MatchString(t.Name) {
			panic("tool registry: invalid tool name")
		}
		if _, dup := workspaceTools[t.Name]; dup {
			panic("tool registry: tool " + t.Name + " is registered twice")
		}
		if handlers[t.Name] == nil {
			panic("tool registry: tool " + t.Name + " has no handler")
		}
		// SECURITY: a gateway write tool is refused unless its toolkit is on the short list of
		// reviewed ones (the task board, T8); such a tool has Write set, so the tool route, MCP and
		// agent runs require the editor role and, in runs, an approval for it (OWASP LLM06).
		if t.Write && !gatewayWriteToolkits[name] {
			panic("tool registry: gateway tools are read-only in this version: " + t.Name)
		}
		t.Toolkit, t.Kind = name, toolKindGateway
		workspaceTools[t.Name] = t
		gatewayToolHandlers[t.Name] = handlers[t.Name]
	}
	toolkitVersions[name] = version
}

// runGatewayTool is the runner of the gateway kind: it finds the tool's handler, runs it under
// the call's deadline, and returns the answer in the shape of toolResultView (so the tool route,
// agent runs and MCP sessions read gateway tools exactly like node tools).
func runGatewayTool(a *nodeAttach, c *toolCall) (Map, *apiErr) {
	h := gatewayToolHandlers[c.tool.Name]
	if h == nil || a == nil || a.g == nil {
		// SECURITY: a tool in the table with no handler is refused, never run by a default
		// (fail closed, CWE-862).
		return nil, newErr(501, "this tool has no handler on this gateway", "not_implemented")
	}
	if !a.g.toolOffered(c.tool) {
		return nil, newErr(503, "this toolkit is not enabled on this gateway", "service_unavailable")
	}
	// SECURITY: the handler sees the caller's context (a client that leaves or a cancelled run
	// stops it) and the call's deadline (CWE-400).
	ctx, cancel := context.WithTimeout(c.ctx, c.timeout)
	defer cancel()
	call := *c
	call.ctx = ctx
	result, isErr, e := h(a.g, &call)
	if e != nil {
		return nil, e
	}
	if result == nil {
		result = Map{}
	}
	// SECURITY: the answer is data for the caller or the model, marked untrusted like a node's
	// (OWASP LLM01); the field names are those of toolResultView.
	return Map{"object": "workspace.tool_result", "project_id": c.pr.ID, "tool": c.tool.Name, "toolkit": c.tool.Toolkit,
		"is_error": isErr, "untrusted": true, "structured": result}, nil
}

// listToolkits serves GET /v1/toolkits: every toolkit in the table with its kind, version and
// tools (name, access class, approval rule, description, argument schema, and whether a model
// may use it in agent runs), and whether this gateway has a runner for the kind. "enabled" says
// whether workspace tools are on at all.
func (g *Gateway) listToolkits(w http.ResponseWriter) *apiErr {
	byKit := map[string][]workspaceTool{}
	for _, t := range workspaceTools {
		byKit[t.Toolkit] = append(byKit[t.Toolkit], t)
	}
	names := make([]string, 0, len(byKit))
	for n := range byKit {
		names = append(names, n)
	}
	sort.Strings(names)
	data := make([]Map, 0, len(names))
	for _, name := range names {
		tools := byKit[name]
		if !g.toolOffered(tools[0]) {
			continue // a toolkit this gateway has switched off is not listed
		}
		sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
		kind := tools[0].Kind
		list := make([]Map, 0, len(tools))
		for _, t := range tools {
			params := t.Params
			if params == nil {
				params = Map{"type": "object"}
			}
			list = append(list, Map{"name": t.Name, "access": toolAccessClass(t), "approval": toolApproval(t),
				"runs_on":    toolPlace(t), // the place a person can switch on or off for a run (tool_route.go)
				"agent_runs": runToolKindOK(t.Kind) && (t.Kind != toolKindSandbox || g.Cfg.Exec == "all" || g.Cfg.Exec == "admin"),
				// MCP sessions: host and gateway tools; sandbox tools only in exec sessions (GATEWAY_MCP_EXEC).
				"mcp_sessions": g.mcp != nil && (modelToolKindOK(t.Kind) || (t.Kind == toolKindSandbox && g.Cfg.MCPExec)), "description": t.Desc, "parameters": params})
		}
		data = append(data, Map{"name": name, "version": toolkitVersions[name], "kind": kind,
			"runner": toolRunners[kind] != nil, "tools": list})
	}
	return ok(w, Map{"object": "list", "enabled": g.toolsEnabled() == nil, "data": data})
}
