// node_workspace_tools.go runs a workspace tool on the node that holds a project's copy
// (MASTER-TODO section 4, slice F2; design record docs/features/files-workspaces-agents-mcp-design.md
// decision D10; guide docs/features/node-workspace-tools.md, section "Calling tools through
// the gateway"; NODE-SPEC section 3.4 workspace_tool).
//
//	GET  /v1/projects/{id}/workspace/tools          the tools of the project's copy     (viewer)
//	POST /v1/projects/{id}/workspace/tools/{tool}   run one {arguments?, timeout_ms?}  (viewer: read tools;
//	                                                                                    editor: write tools)
//
// How it works: a project copied to a node (POST .../workspace/sync, node_workspace.go) can
// be read and changed in place by tools. The gateway looks the tool up in its own table,
// checks the caller's project role against the tool's access (read or write), checks the
// arguments, and runs the call with the runner of the tool's kind:
//   - kind "host": the node's supervised MCP host (slice F1). The gateway sends the node a
//     signed workspace_tool command and waits for its answer;
//   - kind "sandbox": the node's sandbox runner (platform roadmap phase 5, toolkits exec-sandbox
//     and git, node_workspace_sandbox.go): the gateway signs a run_job on a snapshot of the
//     copy; the steps run without network and their changes are discarded with the sandbox.
//
// Changes a write tool makes stay on the node until an editor brings them back with
// POST .../workspace/sync/delta (node_workspace_delta.go), which commits a new version.
//
// Inputs / trust boundaries: the routes carry a user API key (project role checked on every
// call). The tool arguments are written by a model or a client and are untrusted; the node's
// answer is untrusted too (its fields are checked, and its content is passed on marked
// untrusted, never interpreted).
//
// SECURITY controls:
//   - Deny by default: off unless GATEWAY_WORKSPACE_TOOLS is set (it needs
//     GATEWAY_WORKSPACE_SYNC); only tools in the gateway's own table run; whether a tool
//     writes comes from that table, never from the node (a node cannot turn a write tool
//     into a read tool for viewers) (NIST AC-3, AC-6, CWE-862, CWE-863).
//   - Least privilege: viewers may run read tools only, editors also write tools; a node in
//     read-only mode does not offer write tools and is not sent them.
//   - Input validation: only the fields arguments and timeout_ms; arguments must be an
//     object of at most 2 MiB encoded; every path argument must be a canonical workspace
//     path (validWorkspacePath) and must not use the toolkit's temporary-file prefix; the
//     deadline is 1 to 300 seconds (CWE-20, CWE-22, CWE-400). The node and the toolkit
//     check again (defense in depth).
//   - Bounded resources: one call per project at a time, at most 32 calls per gateway,
//     key rate limits (enforce) on every call, and a wait bounded by the call's deadline
//     plus the node's heartbeat allowance (CWE-400, CWE-770).
//   - No interleaving: a call is refused while the project's copy or its delta is running,
//     and a copy or delta is refused while a call runs (CWE-362).
//   - Untrusted output: results are returned with untrusted:true, as data for the model,
//     never as instructions or policy (OWASP LLM01).
//   - Errors are fixed reason codes (CWE-209); logs carry key, project, tool, outcome and
//     duration only, never arguments or results (NIST AU-2, AU-3, CWE-532).
//
// Dependencies: Go standard library only.
package gateway

import (
	"context"
	"encoding/json"
	"log"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/agent"
)

const (
	// workspaceToolsFeature is what a node advertises in workspace.features while its tool
	// host runs.
	workspaceToolsFeature = "tools_v1"
	// toolKindHost tools run in the node's supervised MCP host (workspace_tool command).
	toolKindHost = "host"
	// toolKindSandbox tools run through the sandbox runner (node_workspace_sandbox.go).
	toolKindSandbox = "sandbox"
	// maxToolArgBytes caps the encoded arguments of one call (a 1 MiB write_file fits).
	maxToolArgBytes = agent.MaxToolArgBytes
	// defaultToolTimeout, minToolTimeout and maxToolTimeout bound a call's deadline. The
	// node lowers it further to its own mcp_host.call_timeout_s.
	defaultToolTimeout = 30 * time.Second
	minToolTimeout     = time.Second
	maxToolTimeout     = 300 * time.Second
	// maxNodeTools bounds how many tool entries of a node's capabilities are read.
	maxNodeTools = 64
	// toolTempPrefix is the toolkit's reserved temporary-file prefix (never a user path).
	toolTempPrefix = ".p2p-tmp-"
)

// toolResultMargin is added to a call's deadline for the command to reach the node and its
// answer to come back (a variable so tests can shorten it).
var toolResultMargin = 5 * time.Second

// maxConcurrentToolCalls bounds the calls a gateway waits on at once, across all projects
// (a variable so tests can lower it).
//
// SECURITY: each running call holds a goroutine and a result channel; the cap keeps a flood
// of calls on many projects from exhausting the gateway (CWE-400, NIST SC-5).
var maxConcurrentToolCalls = 32

var toolNameRe = agent.ToolNameRe

// workspaceTool is the gateway's own description of one tool; the type lives in internal/agent (ADR-051 R-3 step 6).
type workspaceTool = agent.WorkspaceTool

// toolCall is one checked call handed to a runner.
type toolCall struct {
	ctx     context.Context // ends when the client goes away (or the agent run that made the call stops)
	pr      *Project
	keyID   string
	key     *APIKey // the caller's key (role and concurrency slots for sandbox tools)
	need    Trust   // the caller's required level: the key's min_trust, raised by X-P2P-Trust (trust.go)
	tool    workspaceTool
	args    Map
	timeout time.Duration
	// os names the copy the call runs on: "" (the default copy, else the Windows one) or
	// "windows" (ADR-035 U1b; resolveLocked). Set from the request's "os" field.
	os string
	// scope is what a process session belongs to (shell_session_tools.go): the agent run or mission
	// that made the call; empty for direct calls (the key's own session). Set by execWorkspaceTool.
	scope string
	// peerID and node name the tools node that ran the call (set by runHostTool once queued; "" when the call ran
	// in the gateway or on a runner without a contributor). Read by the solved-run bonus (run_bonus.go, P11-8).
	peerID, node string
	// maxLinks raises the most links of a web page above netMaxLinks (0: not). Set by the gateway's own web jobs only
	// (web_jobs.go), never from a request.
	maxLinks int
}

// toolRunner runs a checked call and returns the JSON answer for the client.
type toolRunner func(a *nodeAttach, c *toolCall) (Map, *apiErr)

var (
	// workspaceTools is the tool table (name -> tool). Tools of a new kind are added here
	// together with a runner in toolRunners (the sandbox tools are added by
	// node_workspace_sandbox.go's init).
	workspaceTools = builtinWorkspaceTools()
	// toolRunners maps a tool kind to its runner. A kind without one is refused with 501.
	toolRunners = map[string]toolRunner{toolKindHost: runHostTool}
)

// builtinWorkspaceTools is the fs-workspace toolkit of the Go node (slice F1; version 1.1.0
// since slice H2, 1.3.0 with the snapshot tools). It must list the same tools, path arguments and write flags as
// P2P-AI-Nodes/Go/internal/node/toolkits.go, and the same descriptions and argument schemas as
// its tools.mjs (the toolkit checks the arguments against its own copy, so a schema here that
// drifts only misleads the model). TestWorkspaceToolTableMatchesToolkit compares this table
// with tools.mjs.
func builtinWorkspaceTools() map[string]workspaceTool {
	root := map[string]bool{"path": true}
	path := func(desc string) Map { return Map{"type": "string", "maxLength": 4096, "description": desc} }
	boolean := func(desc string) Map { return Map{"type": "boolean", "description": desc} }
	integer := func(lo, hi int, desc string) Map {
		m := Map{"type": "integer", "minimum": lo, "description": desc}
		if hi > 0 {
			m["maximum"] = hi
		}
		return m
	}
	schema := func(props Map, required ...string) Map {
		m := Map{"type": "object", "properties": props, "additionalProperties": false}
		if len(required) > 0 {
			m["required"] = required
		}
		return m
	}
	list := []workspaceTool{
		{Name: "list_files", PathArgs: []string{"path"}, RootOK: root,
			Desc: "List the files and folders of a workspace folder. Links are shown but never followed.",
			Params: schema(Map{"path": path("Folder to list, relative to the workspace root; empty for the root."),
				"recursive":   boolean("Also list sub-folders."),
				"max_entries": integer(1, 1000, "Most entries to return (default 200).")})},
		{Name: "stat_file", PathArgs: []string{"path"}, RootOK: root,
			Desc:   "Show the type, size, modification time and SHA-256 of one file or folder.",
			Params: schema(Map{"path": path("File or folder, relative to the workspace root.")}, "path")},
		{Name: "read_file", PathArgs: []string{"path"},
			Desc: "Read part of a file as UTF-8 text or base64. Use offset and length to page through large files.",
			Params: schema(Map{"path": path("File, relative to the workspace root."),
				"offset":   integer(0, 0, "First byte to read (default 0)."),
				"length":   integer(1, 256*1024, "Most bytes to read (default 65536)."),
				"encoding": Map{"type": "string", "enum": []string{"utf8", "base64"}, "description": "utf8 (default) or base64 for binary files."}}, "path")},
		{Name: "search_text", PathArgs: []string{"path"}, RootOK: root,
			Desc: "Find lines containing a literal text (no regular expressions) in the workspace's text files.",
			Params: schema(Map{"query": Map{"type": "string", "minLength": 1, "maxLength": 256, "description": "Text to find."},
				"path":              path("Folder to search, relative to the workspace root; empty for the root."),
				"case_sensitive":    boolean("Match letter case (default true)."),
				"max_results":       integer(1, 200, "Most matching lines to return (default 50)."),
				"include_documents": boolean("Also search the text of Word, Excel, PowerPoint and OpenDocument files, at most 50 per call (default false).")}, "query")},
		// fs-workspace 1.1.0 (slice H2, docs/features/text-extraction-and-search.md). A node with
		// an older toolkit does not offer these, and calls to them get 409 tool_unavailable.
		{Name: "find_files", PathArgs: []string{"path"}, RootOK: root,
			Desc: "Find files whose path matches a pattern: * and ? match within a name, ** matches any folders. A pattern without / matches file names in any folder.",
			Params: schema(Map{"pattern": Map{"type": "string", "minLength": 1, "maxLength": 256, "description": "Pattern, for example *.md or src/**/*_test.go."},
				"path":           path("Folder to search, relative to the workspace root; empty for the root."),
				"case_sensitive": boolean("Match letter case (default true)."),
				"max_results":    integer(1, 1000, "Most files to return (default 200).")}, "pattern")},
		{Name: "file_info", PathArgs: []string{"path"},
			Desc:   "Tell what a file is from its content: format, media type, text encoding, size, SHA-256, and whether extract_text can read it.",
			Params: schema(Map{"path": path("File, relative to the workspace root.")}, "path")},
		{Name: "extract_text", PathArgs: []string{"path"},
			Desc: "Return the readable text of a text, HTML, Word (docx), Excel (xlsx), PowerPoint (pptx), OpenDocument or simple (unencrypted, Flate-compressed text) PDF file, with the sheets or slides each page covers. Scanned PDFs, other formats and encrypted files fail with a clear code. Use offset to page.",
			Params: schema(Map{"path": path("File, relative to the workspace root."),
				"offset":    integer(0, 0, "First character of the extracted text to return (default 0)."),
				"max_chars": integer(1, 256*1024, "Most characters to return (default 65536).")}, "path")},
		{Name: "write_file", Write: true, PathArgs: []string{"path"},
			Desc: "Create or replace a file atomically with UTF-8 text or base64 content.",
			Params: schema(Map{"path": path("File, relative to the workspace root."),
				"text":            Map{"type": "string", "maxLength": 1 << 20, "description": "New content as UTF-8 text."},
				"base64":          Map{"type": "string", "maxLength": (1<<20 + 2) / 3 * 4, "description": "New content as base64 (instead of text)."},
				"create_parents":  boolean("Create missing folders (default false)."),
				"expected_sha256": Map{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "Only write if the current file has this SHA-256."},
				"must_not_exist":  boolean("Only write if the file does not exist yet.")}, "path")},
		{Name: "make_directory", Write: true, PathArgs: []string{"path"},
			Desc: "Create a folder in the workspace.",
			Params: schema(Map{"path": path("Folder, relative to the workspace root."),
				"parents": boolean("Also create missing parent folders; an existing folder is not an error (default false).")}, "path")},
		{Name: "move_path", Write: true, PathArgs: []string{"from", "to"},
			Desc: "Move or rename a file or folder inside the workspace.",
			Params: schema(Map{"from": path("Existing file or folder, relative to the workspace root."),
				"to":        path("New path, relative to the workspace root; its folder must exist."),
				"overwrite": boolean("Replace an existing file at the new path (default false).")}, "from", "to")},
		{Name: "delete_path", Write: true, PathArgs: []string{"path"},
			Desc: "Delete a file, or a folder (non-empty folders need recursive).",
			Params: schema(Map{"path": path("File or folder, relative to the workspace root."),
				"recursive": boolean("Delete a folder and everything in it (default false).")}, "path")},
		// fs-workspace 1.3.0 (docs/features/workspace-snapshots.md): snapshots kept beside the copy on
		// its node. Saving and dropping one do not change the workspace, but they write to the
		// node's disk and decide which rollback points exist, so they are write tools too: the
		// editor role, and an approval when a model calls them (AC-3, AC-6). A node with an older
		// toolkit does not offer them (409 tool_unavailable).
		{Name: "workspace_snapshot", Write: true,
			Desc:   "Save a snapshot of every file in the workspace, to return to later with workspace_restore. At most 4 snapshots are kept; drop one with workspace_snapshot_drop to make room.",
			Params: schema(Map{"label": Map{"type": "string", "maxLength": 80, "description": "Short note to recognise the snapshot, for example before-refactor."}})},
		{Name: "workspace_restore", Write: true,
			Desc:   "Put the workspace back exactly as a snapshot saved it: changed files are restored and files created since are deleted.",
			Params: schema(Map{"snapshot_id": Map{"type": "string", "pattern": "^[0-9a-f]{16}$", "description": "Id returned by workspace_snapshot."}}, "snapshot_id")},
		{Name: "workspace_snapshots",
			Desc:   "List the snapshots of the workspace, oldest first.",
			Params: schema(Map{})},
		{Name: "workspace_snapshot_drop", Write: true,
			Desc: "Delete one snapshot, or all of them, to free space. The workspace files are not changed.",
			Params: schema(Map{"snapshot_id": Map{"type": "string", "pattern": "^[0-9a-f]{16}$", "description": "Snapshot to delete."},
				"all": boolean("Delete every snapshot of the workspace (instead of snapshot_id).")})},
		// fs-workspace 1.4.0: what changed since a snapshot (read only; the node computes the diff).
		{Name: "workspace_diff", PathArgs: []string{"path"}, RootOK: root,
			Desc: "Show what changed in the workspace since a snapshot: added, modified and deleted files, with a unified diff of each text file. Without snapshot_id the newest snapshot is used. Changes nothing.",
			Params: schema(Map{"snapshot_id": Map{"type": "string", "pattern": "^[0-9a-f]{16}$", "description": "Snapshot to compare with (default: the newest)."},
				"path":      path("Only this folder or file, relative to the workspace root; empty for the whole workspace."),
				"max_files": integer(1, 200, "Most changed files to list (default 50)."),
				"diff":      boolean("Include the line changes of each text file (default true); false lists the files only.")})},
	}
	m := make(map[string]workspaceTool, len(list))
	for _, t := range list {
		t.Toolkit, t.Kind = "fs-workspace", toolKindHost
		m[t.Name] = t
	}
	return m
}

// toolsEnabled reports whether workspace tools are on.
func (g *Gateway) toolsEnabled() *apiErr {
	if g.attach == nil || !g.Cfg.WorkspaceSync || !g.Cfg.WorkspaceTools {
		return newErr(503, "workspace tools are not enabled on this gateway", "service_unavailable")
	}
	return nil
}

// nodeToolNames reads the tool names a peer offers (capabilities.workspace.tools.tools),
// keeping only names in the gateway's table, plus every sandbox tool when the peer's runner
// and node take workspace snapshots. Caller holds a.mu.
//
// SECURITY: capabilities are node data: only known names are kept and the list is bounded;
// the write flag a node reports is ignored (the gateway's table decides) (CWE-20).
func nodeToolNames(p *attachedPeer) map[string]bool {
	out := map[string]bool{}
	if p == nil {
		return out
	}
	if p.sandbox != nil && p.sandbox.Workspace {
		for name, t := range workspaceTools {
			// Process-session tools only on a runner and node that keep sessions (sessions_v1). On a
			// Windows runner only the tools that run the caller's argv or have a Windows build
			// (windowsSandboxTool); on any other runner no Windows-only tool (windowsOnlyTool).
			win := runnerFamily(p) == syncOSWindows
			if t.Kind == toolKindSandbox && (!sessionToolNames[name] || p.sandbox.Sessions) &&
				(!win || windowsSandboxTool(name)) && (win || !windowsOnlyTool(name)) {
				out[name] = true
			}
		}
	}
	if hasWorkspaceFeature(p, workspaceDeltaFeature) {
		// Not a tool: marks that the node can send the copy's changes back, for gateway tools built on it
		// (git_commit, gatewayToolNeeds). "#" never starts a tool name, so it cannot collide with one.
		out[nodeFeatureDelta] = true
	}
	if !hasWorkspaceFeature(p, workspaceToolsFeature) {
		return out
	}
	ws, _ := p.caps["workspace"].(Map)
	desc, _ := ws["tools"].(Map)
	list, _ := desc["tools"].([]any)
	for i, v := range list {
		if i >= maxNodeTools {
			break
		}
		e, _ := v.(Map)
		name, _ := e["name"].(string)
		if t, ok := workspaceTools[name]; ok && t.Kind == toolKindHost {
			out[name] = true
		}
	}
	return out
}

// listWorkspaceTools serves GET /v1/projects/{id}/workspace/tools: every tool the gateway
// knows, whether the copy's node offers it now, and whether the caller's role allows it.
func (g *Gateway) listWorkspaceTools(w http.ResponseWriter, r *http.Request, k *APIKey, id string) *apiErr {
	if e := g.toolsEnabled(); e != nil {
		return e
	}
	listOS, e := readCopyOS(r) // ?os=windows lists the Windows copy's tools (ADR-035 U1b)
	if e != nil {
		return e
	}
	// ?names=os lists OS-named tools (tool_names.go): each copy tool once per ready copy, the
	// others once with the gateway prefix. Allow-list (CWE-20).
	byOS := false
	switch r.URL.Query().Get("names") {
	case "":
	case "os":
		byOS = true
	default:
		return newErr(400, `names must be "os" or left out`, "invalid_request")
	}
	if byOS && listOS != "" {
		return newErr(400, "names=os lists every copy; leave os out", "invalid_request")
	}
	pr, role, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	// The caller's level, looked up before any lock (in shared mode the key store asks Redis).
	need := g.Keys.TrustOf(k)
	if !byOS {
		cp := g.attach.readyCopy(pr.ID, g.attach.wsyncResolve(pr.ID, listOS))
		out := Map{"object": "list", "project_id": pr.ID, "copy": false}
		offered := g.attach.offeredOn(cp, need)
		if offered != nil {
			out["copy"], out["peer_id"], out["base_version"] = true, cp.PeerID, cp.Version
		}
		out["data"] = g.toolEntries(k, role, need, offered, "", false, nil)
		return ok(w, out)
	}
	out := Map{"object": "list", "project_id": pr.ID, "names": "os"}
	var data []Map
	var copies []Map
	for _, osName := range nodeCopyOS {
		cp := g.attach.readyCopy(pr.ID, copyKey(pr.ID, osName))
		if cp == nil {
			continue
		}
		offered := g.attach.offeredOn(cp, need)
		prefix := copyPrefix(osName)
		copies = append(copies, Map{"os": prefix, "peer_id": cp.PeerID, "base_version": cp.Version, "online": offered != nil})
		data = append(data, g.toolEntries(k, role, need, offered, osName, true, func(t workspaceTool) bool { return toolUsesCopy(t) })...)
	}
	// Tools that use no copy, once (their availability does not depend on a copy).
	data = append(data, g.toolEntries(k, role, need, nil, "", true, func(t workspaceTool) bool { return !toolUsesCopy(t) })...)
	if copies == nil {
		copies = []Map{}
	}
	out["copies"], out["data"] = copies, data
	return ok(w, out)
}

// wsyncResolve is resolveLocked under wsync.mu.
func (a *nodeAttach) wsyncResolve(pid, osWant string) string {
	a.wsync.mu.Lock()
	defer a.wsync.mu.Unlock()
	a.wsync.initLocked()
	return a.wsync.resolveLocked(pid, osWant)
}

// readyCopy is a snapshot of the ready copy in slot key, or nil. Takes wsync.mu.
func (a *nodeAttach) readyCopy(pid, key string) *projectSync {
	a.wsync.mu.Lock()
	defer a.wsync.mu.Unlock()
	a.wsync.initLocked()
	if st := a.wsync.projects[key]; st != nil && st.State == "ready" {
		c := *st
		return &c
	}
	return nil
}

// offeredOn is the set of node tools the node holding cp offers to a caller at level need; nil
// when cp is nil, its node is gone, not approved or below the caller's level.
//
// SECURITY: a node below the caller's level offers nothing to this caller, as runHostTool would
// refuse the call (trust.go, NIST AC-4).
func (a *nodeAttach) offeredOn(cp *projectSync, need Trust) map[string]bool {
	if cp == nil || a.peerState(cp.PeerID, cp.session, a.offlineAfter()) != "" {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.peers[cp.PeerID]
	if p != nil && a.approved(p.peerID) && p.node != nil && p.node.Trust().Meets(need) {
		return nodeToolNames(p)
	}
	return nil
}

// toolEntries builds the tool list entries for one copy's offered node tools. With named set,
// each entry's name is the OS-named form for osName and keep chooses the tools listed.
func (g *Gateway) toolEntries(k *APIKey, role string, need Trust, offered map[string]bool, osName string, named bool, keep func(workspaceTool) bool) []Map {
	a := g.attach
	// Internet tools need no copy: any approved node with a web runner at the caller's level
	// serves them (net_tools.go). Asked once, and only where the operator turned them on.
	netAvail := g.toolOffered(webFetchTool) && a.netAvailable(need, runOrigin(k), false)
	browseAvail := netAvail && a.netAvailable(need, runOrigin(k), true)
	// A compose test reads the file from the copy, then goes to any approved node with a compose broker at the
	// caller's level (compose_test_tools.go). Asked only where the operator turned compose tests on.
	composeAvail := g.toolOffered(composeUpTestTool) && a.composeAvailable(need, runOrigin(k))
	names := make([]string, 0, len(workspaceTools))
	for n := range workspaceTools {
		names = append(names, n)
	}
	sort.Strings(names)
	data := make([]Map, 0, len(names))
	for _, n := range names {
		t := workspaceTools[n]
		if !g.toolOffered(t) {
			continue // a toolkit this gateway has switched off (ADR-019 gates)
		}
		if keep != nil && !keep(t) {
			continue
		}
		access, needRole := "read", roleViewer
		switch {
		case t.Net:
			access = "net"
		case t.Exec:
			access, needRole = "exec", roleEditor
		case t.Write:
			access, needRole = "write", roleEditor
		}
		avail := offered[n] && toolRunners[t.Kind] != nil
		if t.Kind == toolKindGateway {
			avail = toolRunners[t.Kind] != nil // runs in the gateway: no node needed
			for _, dep := range gatewayToolNeeds[n] {
				avail = avail && offered[dep] // a gateway tool built on node tools needs them on the copy's node
			}
		}
		if t.Kind == toolKindNet {
			avail = netAvail && toolRunners[t.Kind] != nil
			if t.Name == webBrowseTool.Name {
				avail = browseAvail && toolRunners[t.Kind] != nil // only a runner with a browser
			}
		}
		if t.Kind == toolKindCompose {
			avail = offered["read_file"] && composeAvail && toolRunners[t.Kind] != nil
		}
		allowed := roleAtLeast(role, needRole) && (!t.Exec || g.execAllowed(k)) && (!t.Net || g.netAllowed(k))
		e := Map{"name": n, "toolkit": t.Toolkit, "kind": t.Kind, "access": access, "available": avail, "allowed": allowed}
		if named {
			e["name"], e["tool"] = qualifiedToolName(t, osName), n
			if toolUsesCopy(t) {
				e["os"] = copyPrefix(osName)
			}
		}
		data = append(data, e)
	}
	return data
}

// runWorkspaceTool serves POST /v1/projects/{id}/workspace/tools/{tool}.
func (g *Gateway) runWorkspaceTool(w http.ResponseWriter, r *http.Request, k *APIKey, id, name string) *apiErr {
	if e := g.toolsEnabled(); e != nil {
		return e
	}
	// A name is either a plain tool (read_file) or an OS-named one (linux.filesystem.read_file,
	// tool_names.go) that also picks the copy.
	var t workspaceTool
	var known, qualified bool
	qualOS := ""
	if isQualifiedToolName(name) {
		t, qualOS, known = parseQualifiedTool(name)
		qualified = true
	} else {
		t, known = workspaceTools[name]
		known = known && toolNameRe.MatchString(name)
	}
	if !known {
		return newErr(404, "no such workspace tool", "unknown_tool")
	}
	pr, role, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	// SECURITY: the tool's access comes from the gateway's table (AC-3, AC-6). Running code
	// needs the editor role and the operator's GATEWAY_EXEC for this key, as POST /v1/runs does.
	need := roleViewer
	if t.Write || t.Exec {
		need = roleEditor
	}
	if !roleAtLeast(role, need) {
		return projectErr(errForbiddenRole)
	}
	if t.Exec && !g.execAllowed(k) {
		return newErr(403, "this gateway does not run code for this key (GATEWAY_EXEC)", "exec_not_allowed")
	}
	// SECURITY: internet tools only for keys the operator's GATEWAY_NET_TOOLS covers (NIST AC-3).
	// A direct call is a person's or a client's own request for one address, so it waits for no
	// approval; a model's calls in agent runs do (agent_runs_exec.go).
	if t.Net && !g.netAllowed(k) {
		return errNetNotAllowed()
	}
	// SECURITY: a toolkit this gateway has switched off (its gate, such as GATEWAY_SHELL_SESSIONS)
	// is refused on a direct call too, not only left out of the list (NIST AC-3, CM-7).
	if !g.toolOffered(t) {
		return newErr(503, "this toolkit is not enabled on this gateway", "service_unavailable")
	}
	body, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	// Optional "os" picks the copy (ADR-035 U1b): an allow-list, taken out before the other fields
	// are checked (CWE-20).
	callOS := ""
	if v, has := body["os"]; has {
		if qualified {
			return newErr(400, `the tool name already names the copy; leave "os" out`, "invalid_request")
		}
		if v != syncOSWindows && v != syncOSUniversal {
			return newErr(400, `"os" must be "windows", "universal" or left out`, "invalid_request")
		}
		callOS = v.(string)
		delete(body, "os")
	}
	if e := g.pickToolCopy(pr.ID, t, qualified, qualOS, &callOS); e != nil {
		return e
	}
	args, timeout, e := parseToolRequest(body, t)
	if e != nil {
		return e
	}
	if t.Name == webBrowseTool.Name {
		// A browser job may take up to the runner's 120 s plus the node's margin, longer than the
		// server's 60 s write timeout; this one answer gets a bounded later deadline (CWE-400).
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(120*time.Second + netBrowseNodeMargin + 30*time.Second))
	}
	if t.Name == composeUpTestTool.Name {
		// A compose test may take up to 600 s plus pulls and clean-up: this one answer gets a deadline bounded by the
		// call's own timeout_s (CWE-400).
		composeExtendDeadline(w, g.attach, args)
	}
	// SECURITY: a tool call's arguments (a file's new text, a search pattern) are the caller's
	// data like a prompt, so they go only to a node at or above the caller's level, which may
	// be stricter than that of the member who started the copy. The header only raises the
	// level; an unknown or repeated one is a 400 (trust.go, NIST AC-4, CWE-807).
	trust, e := g.requiredTrust(r, k)
	if e != nil {
		return e
	}
	res, e := g.execWorkspaceTool(&toolCall{ctx: r.Context(), pr: pr, keyID: k.ID, key: k, need: trust, tool: t, args: args, timeout: timeout, os: callOS}, "")
	if e != nil {
		return e
	}
	return ok(w, res)
}

// pickToolCopy settles which copy a direct tool call runs on (ADR-035 U1, tool_names.go). An
// OS-named call runs on that kind's copy only: copy_os_unavailable (409) when it is not ready. A
// plain call without "os" on a project with copies of both kinds is os_prefix_required (409),
// naming the choices. Tools that use no copy are not affected.
//
// SECURITY: strict routing, no fall back to the other OS (NIST AC-4, CWE-20).
func (g *Gateway) pickToolCopy(pid string, t workspaceTool, qualified bool, qualOS string, callOS *string) *apiErr {
	if !toolUsesCopy(t) || g.attach == nil {
		return nil
	}
	kinds := g.attach.readyCopyKinds(pid)
	if qualified {
		want := copyPrefix(qualOS)
		if !containsStr(kinds, want) {
			return newErr(409, "this project has no ready "+want+" copy; start one with POST .../workspace/sync", "copy_os_unavailable")
		}
		*callOS = qualOS
		return nil
	}
	if *callOS == "" && len(kinds) > 1 {
		return newErr(409, "this project has more than one copy; name one: "+strings.Join(osPrefixChoices(t, kinds), " or "), "os_prefix_required")
	}
	return nil
}

// execWorkspaceTool runs a checked call with the runner of its tool's kind and logs the
// outcome. via names the agent run that made the call ("" for a client's direct call).
//
// SECURITY: the log line carries key, project, tool, outcome and duration only, never the
// arguments or the result (NIST AU-3, CWE-532). A tool error adds a short reason built from the
// numbers and enums of the result (toolFailReason), never from its output text.
func (g *Gateway) execWorkspaceTool(c *toolCall, via string) (Map, *apiErr) {
	run := toolRunners[c.tool.Kind]
	if run == nil {
		return nil, newErr(501, "tools of this kind cannot run on this gateway yet", "not_implemented")
	}
	if c.scope == "" {
		c.scope = via
	}
	if via != "" {
		via = " for " + via
	}
	start := time.Now()
	res, e := run(g.attach, c)
	ms := time.Since(start).Milliseconds()
	switch {
	case e != nil:
		g.tstats.record(c.tool.Name, "refused", via, ms)
		log.Printf("workspace tools: key %s ran %s on project %s%s: refused (%s) after %d ms", c.keyID, c.tool.Name, c.pr.ID, via, e.code, ms)
	case res["is_error"] == true:
		g.tstats.record(c.tool.Name, "tool_error", via, ms)
		// A command or test that ran and exited non-zero is an ordinary failing result (the seeded
		// bug of a mission is expected to fail its test); a command that could not start, was not
		// found, timed out or was killed is a real tool error. The two read differently in the log.
		reason, infra := toolFailReason(res)
		kind := "failing result"
		if infra {
			kind = "TOOL ERROR"
		}
		log.Printf("workspace tools: key %s ran %s on project %s%s: %s (%s) in %d ms", c.keyID, c.tool.Name, c.pr.ID, via, kind, reason, ms)
	default:
		g.tstats.record(c.tool.Name, "ok", via, ms)
		log.Printf("workspace tools: key %s ran %s on project %s%s: ok in %d ms", c.keyID, c.tool.Name, c.pr.ID, via, ms)
	}
	return res, e
}

// parseToolRequest checks a call's body and returns its arguments and deadline.
//
// SECURITY: allow-list of fields, bounded argument size, canonical paths, bounded deadline
// (CWE-20, CWE-22, CWE-400).
func parseToolRequest(body Map, t workspaceTool) (Map, time.Duration, *apiErr) {
	for key := range body {
		if key != "arguments" && key != "timeout_ms" {
			return nil, 0, newErr(400, "unknown field "+safeField(key), "invalid_request")
		}
	}
	args := Map{}
	if raw, present := body["arguments"]; present && raw != nil {
		m, isObj := raw.(Map)
		if !isObj {
			return nil, 0, newErr(400, "arguments must be an object", "invalid_request")
		}
		args = m
	}
	if b, err := json.Marshal(args); err != nil || len(b) > maxToolArgBytes {
		return nil, 0, newErr(413, "the arguments are too large", "too_large")
	}
	for _, key := range t.PathArgs {
		v, present := args[key]
		if !present {
			continue // the toolkit reports a missing required argument as a tool error
		}
		p, isStr := v.(string)
		if !isStr || !validToolPath(p, t.RootOK[key]) {
			return nil, 0, newErr(400, "invalid path in argument "+key, "invalid_request")
		}
	}
	timeout := defaultToolTimeout
	if v, present := body["timeout_ms"]; present {
		f, isNum := v.(float64)
		if !isNum || f != math.Trunc(f) || f < float64(minToolTimeout.Milliseconds()) || f > float64(maxToolTimeout.Milliseconds()) {
			return nil, 0, newErr(400, "timeout_ms must be a whole number from 1000 to 300000", "invalid_request")
		}
		timeout = time.Duration(f) * time.Millisecond
	}
	return args, timeout, nil
}

// safeField returns a field name for an error message: short and printable, else "?".
func safeField(s string) string { return agent.SafeField(s) }

// validToolPath reports whether p may be passed as a path argument: "" when rootOK,
// otherwise a canonical workspace path with no segment using the toolkit's reserved prefix.
func validToolPath(p string, rootOK bool) bool {
	if p == "" {
		return rootOK
	}
	if !validWorkspacePath(p) {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if strings.HasPrefix(seg, toolTempPrefix) {
			return false
		}
	}
	return true
}

// toolErrorStatus maps the error codes a node returns for workspace_tool to an HTTP status.
// Any other code becomes node_error (502).
var toolErrorStatus = map[string]int{
	"invalid_argument": 400, "permission_denied": 403, "not_found": 409, "failed_precondition": 409,
	"resource_exhausted": 422, "unavailable": 503, "deadline_exceeded": 504, "internal": 502,
}

// runHostTool runs a call in the MCP host of the node that holds the project's ready copy.
func runHostTool(a *nodeAttach, c *toolCall) (Map, *apiErr) {
	id := c.pr.ID
	offline := a.offlineAfter()
	// SECURITY: fail closed for any caller that leaves c.need unset (its zero value is the least
	// strict level): the call needs at least the min_trust of the key that makes it, and a key
	// that no longer exists counts as private (KeyStore.TrustOf). Looked up before any lock is
	// taken, because in shared mode the key store asks Redis (trust.go, NIST AC-4, SC-24).
	need := stricterTrust(c.need, a.g.Keys.TrustOf(a.g.Keys.lookup(c.keyID)))
	a.wsync.mu.Lock()
	a.wsync.initLocked()
	// The copy the call names (toolCall.os; ADR-035 U1b), else the default one (resolveLocked).
	slot := a.wsync.resolveLocked(id, c.os)
	st := a.wsync.projects[slot]
	fail := func(e *apiErr) (Map, *apiErr) {
		a.wsync.mu.Unlock()
		return nil, e
	}
	switch {
	case st != nil && st.State == "pending":
		return fail(newErr(409, "a copy of this project is still running", "sync_in_progress"))
	case st == nil || st.State != "ready":
		return fail(newErr(409, "no copy of this project is on a node; start one with POST .../workspace/sync", "no_copy"))
	case a.wsync.deltaRunningLocked(slot):
		return fail(newErr(409, "the copy's changes are being collected", "delta_in_progress"))
	case a.wsync.tools[slot]:
		// SECURITY: one call per project at a time; the node would refuse a second one on
		// the same workspace anyway (CWE-362).
		e := newErr(409, "another tool call on this project is running", "tool_in_progress")
		e.retry = 1
		return fail(e)
	case a.wsync.toolCalls >= maxConcurrentToolCalls:
		e := newErr(503, "too many tool calls are running; retry shortly", "busy")
		e.retry = 1
		return fail(e)
	case a.peerState(st.PeerID, st.session, offline) != "":
		return fail(newErr(409, "the node that held the copy left or restarted; copy the project again", "copy_stale"))
	}
	a.mu.Lock()
	p := a.peers[st.PeerID]
	if p == nil || !a.approved(p.peerID) || !hasWorkspaceFeature(p, workspaceToolsFeature) {
		a.mu.Unlock()
		// SECURITY: a node whose approval was removed keeps its session and its copy, but
		// gets no more calls (AC-3).
		return fail(newErr(409, "the node that holds the copy is not approved or does not run workspace tools", "tools_unsupported"))
	}
	if p.node == nil || !p.node.Trust().Meets(need) {
		// SECURITY: checked at every call, not only when the copy was made: an admin may have
		// lowered the node since, and the caller may need a stricter level than the member who
		// started the copy. Never a fallback to the lower node; a new copy (POST .../sync with
		// a key at the level) moves the project to an eligible node (trust.go, NIST AC-4).
		a.mu.Unlock()
		e := errNoEligibleNode()
		e.msg = "the node that holds the copy is below the required trust level; copy the project again"
		return fail(e)
	}
	if !nodeToolNames(p)[c.tool.Name] {
		// For example a write tool on a node that runs its tools read-only.
		a.mu.Unlock()
		return fail(newErr(409, "the node that holds the copy does not offer this tool", "tool_unavailable"))
	}
	cmd := Map{"workspace_id": st.WorkspaceID, "tool": c.tool.Name, "arguments": c.args,
		"timeout_ms": c.timeout.Milliseconds(), "origin": "public"}
	cid, ch, queued := a.enqueueLocked(p, "workspace_tool", cmd, true)
	a.mu.Unlock()
	if !queued {
		e := newErr(503, "the node is busy; retry shortly", "busy")
		e.retry = 5
		return fail(e)
	}
	a.wsync.tools[slot] = true
	a.wsync.toolCalls++
	c.peerID, c.node = p.peerID, p.node.Name
	cp := *st // the copy cannot change while the call runs (sync and delta refuse)
	a.wsync.mu.Unlock()
	defer func() {
		a.wsync.mu.Lock()
		delete(a.wsync.tools, slot)
		a.wsync.toolCalls--
		a.wsync.mu.Unlock()
	}()
	// SECURITY: the wait is bounded by the call's deadline plus the time a command needs to
	// reach a node (its heartbeat) and come back (CWE-400).
	res, reason := a.waitResultUntil(c.ctx, ch, cp.PeerID, cp.session, cid, offline, c.timeout+offline+toolResultMargin)
	switch reason {
	case "":
	case "timeout":
		return nil, newErr(504, "the node did not answer in time", "timeout")
	case "client_gone", "gateway_stopping":
		return nil, newErr(503, "the call was abandoned", "unavailable")
	default: // node_offline, node_restarted
		return nil, newErr(409, "the node that held the copy left or restarted; copy the project again", "copy_stale")
	}
	return toolResultView(res, &cp, c)
}

// toolResultView checks a node's workspace_tool answer and builds the client's answer.
//
// SECURITY: node data is untrusted: the answer must name this workspace and tool and say
// untrusted:true; only an object (structured) or a string (text) is passed on; error text
// from the node is never shown (CWE-20, CWE-209, OWASP LLM01).
func toolResultView(res Map, cp *projectSync, c *toolCall) (Map, *apiErr) {
	if okv, _ := res["ok"].(bool); !okv {
		e, _ := res["error"].(Map)
		code, _ := e["code"].(string)
		status, known := toolErrorStatus[code]
		if !known {
			return nil, newErr(502, "the node could not run the tool", "node_error")
		}
		ae := newErr(status, "the node refused or could not finish the call ("+code+")", code)
		if code == "unavailable" {
			ae.retry = 5
		}
		return nil, ae
	}
	ws, _ := res["workspace_id"].(string)
	tool, _ := res["tool"].(string)
	isErr, isBool := res["is_error"].(bool)
	untrusted, _ := res["untrusted"].(bool)
	if ws != cp.WorkspaceID || tool != c.tool.Name || !isBool || !untrusted {
		return nil, newErr(502, "the node sent an invalid tool result", "node_error")
	}
	out := Map{"object": "workspace.tool_result", "project_id": c.pr.ID, "tool": tool, "toolkit": c.tool.Toolkit,
		"peer_id": cp.PeerID, "base_version": cp.Version, "is_error": isErr, "untrusted": true}
	if s, isObj := res["structured"].(Map); isObj {
		out["structured"] = s
	} else if t, isStr := res["text"].(string); isStr {
		out["text"] = t
	} else {
		return nil, newErr(502, "the node sent an invalid tool result", "node_error")
	}
	return out, nil
}

// toolFailReason says in a few words why a sandbox tool call counted as an error and whether the
// cause is the toolkit itself (infra true: the command could not start, was not found or not
// executable, timed out or was killed) or only a failing result (tests failed, exit code n). It
// reads only the numbers and fixed fields of the result, so a model-written or self-reported
// string cannot reach the log (CWE-117, CWE-532).
func toolFailReason(res Map) (string, bool) {
	st, _ := res["structured"].(Map)
	if st == nil {
		return "no detail", true
	}
	if res["toolkit"] == netToolkit {
		// A page that could not be fetched: the code is one of the gateway's own fixed words (netPageErrors),
		// never text from the node or the page, and the address is not logged (CWE-532, CWE-117).
		em, _ := st["error"].(Map)
		if code, _ := em["code"].(string); netPageErrors[code] != "" {
			return "page not fetched: " + code, false
		}
		return "page not fetched", false
	}
	if res["toolkit"] == composeTestToolkit {
		return composeFailReason(st) // fixed words only (compose_test_tools.go)
	}
	if _, has := st["start_error"]; has {
		return "command could not start", true
	}
	if st["timed_out"] == true {
		return "timed out", true
	}
	if sig, has := st["signal"]; has && sig != nil && sig != "" {
		return "killed by a signal", true
	}
	code := toInt(st["exit_code"])
	switch code {
	case 127:
		return "exit 127: command not found in the sandbox image", true
	case 126:
		return "exit 126: command not executable", true
	}
	if t, _ := st["tests"].(Map); t != nil {
		return "tests failed: " + strconv.Itoa(toInt(t["passed"])) + " passed, " + strconv.Itoa(toInt(t["failed"])) + " failed, exit " + strconv.Itoa(code), false
	}
	return "exit " + strconv.Itoa(code), false
}
