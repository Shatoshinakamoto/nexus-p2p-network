// node_workspace_tools_test.go covers running workspace tools on a project's node copy
// (node_workspace_tools.go) with the fake node of node_workspace_test.go. The hostile and
// failure cases: viewers running write tools, outsiders, the feature off or misconfigured;
// unknown tools, unknown fields, malformed or oversized arguments, traversal and reserved
// paths, out-of-range deadlines; no copy, a node without tools, a read-only node, a node
// that claims a write tool is a read tool or pads its tool list; concurrent calls, the
// gateway-wide cap, and calls racing a copy or a delta; node answers that fail, carry
// unknown codes, name another workspace or tool, drop the untrusted mark or carry no
// content; a node that never answers, leaves, restarts or loses its approval; a client
// that hangs up; and a tool kind without a runner.
package gateway

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// toolsEnv is syncEnv with workspace tools on, a one-second heartbeat allowance and a short
// result margin (so a node that never answers is noticed quickly).
func toolsEnv(t *testing.T, mod func(*Config)) *attachEnv {
	t.Helper()
	old := toolResultMargin
	toolResultMargin = 200 * time.Millisecond
	t.Cleanup(func() { toolResultMargin = old })
	return syncEnv(t, func(c *Config) {
		c.WorkspaceTools = true
		c.HeartbeatTimeoutSec = 1
		if mod != nil {
			mod(c)
		}
	})
}

// fsWorkspace10Tools are the tools of fs-workspace 1.0.0; 1.1.0 (slice H2) adds
// fsWorkspace11Added, 1.3.0 the snapshot tools, fsWorkspace13Added, and 1.4.0 workspace_diff.
var (
	fsWorkspace10Tools = []string{"delete_path", "list_files", "make_directory", "move_path", "read_file", "search_text", "stat_file", "write_file"}
	fsWorkspace11Added = []string{"extract_text", "file_info", "find_files"}
	fsWorkspace13Added = []string{"workspace_restore", "workspace_snapshot", "workspace_snapshot_drop", "workspace_snapshots"}
	fsWorkspace14Added = []string{"workspace_diff"}
)

// toolCaps is what a Go node running its tool host (fs-workspace 1.4.0) advertises; readOnly
// leaves the write tools out, as the node does in read-only mode.
func toolCaps(readOnly bool) Map {
	names := append(append(append(append([]string{}, fsWorkspace10Tools...), fsWorkspace11Added...), fsWorkspace13Added...), fsWorkspace14Added...)
	return toolCapsOf("1.4.0", names, readOnly)
}

// toolCapsOf is the tools capability of a node with the given toolkit version and tools.
func toolCapsOf(version string, names []string, readOnly bool) Map {
	c := wsDeltaCaps(100)
	ws := c["workspace"].(Map)
	ws["features"] = []any{"sync_v1", "prune_v1", "delta_v1", "tools_v1"}
	var tools []any
	for _, n := range names {
		w := workspaceTools[n].Write
		if w && readOnly {
			continue
		}
		tools = append(tools, Map{"name": n, "write": w})
	}
	ws["tools"] = Map{"toolkit": "fs-workspace", "version": version, "read_only": readOnly, "tools": tools}
	return c
}

// toolNode answers workspace_tool commands (echoing the arguments, or as reply says) and
// passes every other command to the materializer.
type toolNode struct {
	m     *materializer
	mu    sync.Mutex
	calls []Map
	reply func(body Map) Map // nil: a successful echo; a nil answer: never answer
	hold  chan struct{}      // when set, answers wait until it is closed
}

func (n *toolNode) handle(cmd Map) {
	if cmd["type"] != "workspace_tool" {
		n.m.handle(cmd)
		return
	}
	cid := cmd["command_id"].(string)
	body := cmd["workspace_tool"].(Map)
	n.mu.Lock()
	n.calls = append(n.calls, body)
	reply, hold := n.reply, n.hold
	n.mu.Unlock()
	go func() {
		if hold != nil {
			<-hold
		}
		res := Map{"ok": true, "workspace_id": body["workspace_id"], "tool": body["tool"], "is_error": false,
			"untrusted": true, "structured": Map{"echo": body["arguments"]}}
		if reply != nil {
			res = reply(body)
		}
		if res == nil {
			return
		}
		res["command_id"] = cid
		n.m.f.post("/v1/node/command_result", n.m.f.token, res)
	}()
}

func (n *toolNode) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.calls)
}

func (n *toolNode) last() Map {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.calls[len(n.calls)-1]
}

func (n *toolNode) set(reply func(body Map) Map, hold chan struct{}) {
	n.mu.Lock()
	n.reply, n.hold = reply, hold
	n.mu.Unlock()
}

// newToolNode attaches a fake node with caps and starts it.
func newToolNode(t *testing.T, ae *attachEnv, caps Map) (*fakeNode, *toolNode) {
	f := newFakeNode(t, ae)
	tn := &toolNode{m: &materializer{f: f}}
	f.extraCaps, f.onCmd = caps, tn.handle
	f.attach(enroll)
	f.run()
	t.Cleanup(f.shutdown)
	return f, tn
}

// copiedProject makes a project with one file, a viewer, and a ready copy on the node.
func copiedProject(t *testing.T, ae *attachEnv) (owner, viewer, pid string) {
	t.Helper()
	owner, _ = projectKey(t, ae.env)
	viewer, viewerID := projectKey(t, ae.env)
	pid = newProject(t, ae.env, owner, "Tools")
	mustStatus(t, ae.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{viewerID: "viewer"}}), 200, "member")
	a := simpleUpload(t, ae.env, owner, "a.txt", []byte("alpha\n"))
	mustStatus(t, commitTo(ae.env, owner, pid, 0, Map{"path": "a.txt", "file_id": a}), 200, "commit")
	mustStatus(t, ae.call("POST", "/v1/projects/"+pid+"/workspace/sync", owner, nil), 202, "copy")
	if st := waitSync(t, ae, owner, pid); st["state"] != "ready" {
		t.Fatalf("copy: %v", st)
	}
	return owner, viewer, pid
}

func errCode(r resp) string {
	e, _ := r.json["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

func toolPath(pid, tool string) string { return "/v1/projects/" + pid + "/workspace/tools/" + tool }

func TestWorkspaceToolsEndToEnd(t *testing.T) {
	ae := toolsEnv(t, nil)
	f, tn := newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	outsider, _ := projectKey(t, ae.env)

	// The list: every tool, available on the node; viewers may run the read tools only. The
	// sandbox tools are listed too (node_workspace_sandbox_test.go covers them).
	r := mustStatus(t, ae.call("GET", "/v1/projects/"+pid+"/workspace/tools", viewer, nil), 200, "list")
	data := []any{}
	for _, x := range r.json["data"].([]any) {
		if k := x.(map[string]any)["kind"]; k != toolKindSandbox && k != toolKindGateway {
			data = append(data, x)
		}
	}
	if r.json["copy"] != true || r.json["peer_id"] != f.peer || r.json["base_version"] != float64(1) || len(data) != 16 {
		t.Fatalf("list: %s", r.text)
	}
	for _, x := range data {
		e := x.(map[string]any)
		write := workspaceTools[e["name"].(string)].Write
		if e["available"] != true || e["kind"] != "host" || e["toolkit"] != "fs-workspace" || e["allowed"] != !write ||
			(e["access"] == "write") != write {
			t.Fatalf("viewer entry: %v", e)
		}
	}
	mustStatus(t, ae.call("GET", "/v1/projects/"+pid+"/workspace/tools", outsider, nil), 404, "outsider list")

	// A viewer reads; the node gets the signed command with the copy's workspace id.
	r = mustStatus(t, ae.call("POST", toolPath(pid, "read_file"), viewer, Map{"arguments": Map{"path": "a.txt"}}), 200, "read")
	if r.json["object"] != "workspace.tool_result" || r.json["untrusted"] != true || r.json["is_error"] != false ||
		r.json["tool"] != "read_file" || r.json["base_version"] != float64(1) || r.json["peer_id"] != f.peer ||
		r.json["structured"].(map[string]any)["echo"].(map[string]any)["path"] != "a.txt" {
		t.Fatalf("read: %s", r.text)
	}
	if c := tn.last(); c["workspace_id"] != "prj-"+pid || c["tool"] != "read_file" || c["timeout_ms"] != float64(30000) || c["origin"] != "public" {
		t.Fatalf("command: %v", c)
	}
	// SECURITY: a viewer cannot change files; an outsider cannot even tell the project exists.
	if r := mustStatus(t, ae.call("POST", toolPath(pid, "write_file"), viewer, Map{"arguments": Map{"path": "b.txt", "text": "x"}}), 403, "viewer write"); errCode(r) != "forbidden" {
		t.Fatalf("viewer write: %s", r.text)
	}
	mustStatus(t, ae.call("POST", toolPath(pid, "read_file"), outsider, Map{"arguments": Map{"path": "a.txt"}}), 404, "outsider")
	if tn.count() != 1 {
		t.Fatalf("refused calls reached the node: %d", tn.count())
	}
	// An editor writes, with its own deadline; the list says the editor may.
	mustStatus(t, ae.call("POST", toolPath(pid, "write_file"), owner, Map{"arguments": Map{"path": "src/b.txt", "text": "x"}, "timeout_ms": 5000}), 200, "write")
	if c := tn.last(); c["tool"] != "write_file" || c["timeout_ms"] != float64(5000) {
		t.Fatalf("write command: %v", c)
	}
	for _, x := range mustStatus(t, ae.call("GET", "/v1/projects/"+pid+"/workspace/tools", owner, nil), 200, "owner list").json["data"].([]any) {
		if x.(map[string]any)["kind"] != toolKindSandbox && x.(map[string]any)["allowed"] != true {
			t.Fatalf("owner entry: %v", x)
		}
	}
	// The root of the workspace is "" for the tools that allow it; no arguments is fine.
	mustStatus(t, ae.call("POST", toolPath(pid, "list_files"), viewer, Map{"arguments": Map{"path": "", "recursive": true}}), 200, "list root")
	mustStatus(t, ae.call("POST", toolPath(pid, "list_files"), viewer, Map{}), 200, "no arguments")
	// A tool that ran but failed is a 200 with is_error, as in MCP; text results pass through.
	tn.set(func(b Map) Map {
		return Map{"ok": true, "workspace_id": b["workspace_id"], "tool": b["tool"], "is_error": true, "untrusted": true, "text": "no such file"}
	}, nil)
	if r := mustStatus(t, ae.call("POST", toolPath(pid, "stat_file"), viewer, Map{"arguments": Map{"path": "zzz"}}), 200, "tool error"); r.json["is_error"] != true || r.json["text"] != "no such file" || r.json["structured"] != nil {
		t.Fatalf("tool error: %s", r.text)
	}
}

func TestWorkspaceToolsRequestChecks(t *testing.T) {
	ae := toolsEnv(t, nil)
	_, tn := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	for _, name := range []string{"exec", "Read_File", "read_file/x", "..", "%2e%2e", "list_files%00", strings.Repeat("a", 65)} {
		if r := ae.call("POST", toolPath(pid, name), owner, Map{}); r.status != 404 {
			t.Fatalf("tool %q: %d %s", name, r.status, r.text)
		}
	}
	for what, body := range map[string]Map{
		"unknown field":      {"arguments": Map{"path": "a.txt"}, "tool": "write_file"},
		"arguments array":    {"arguments": []any{"a.txt"}},
		"arguments string":   {"arguments": "a.txt"},
		"traversal":          {"arguments": Map{"path": "../a.txt"}},
		"absolute":           {"arguments": Map{"path": "/etc/passwd"}},
		"backslash":          {"arguments": Map{"path": "src\\a.txt"}},
		"dot segment":        {"arguments": Map{"path": "src/./a.txt"}},
		"trailing slash":     {"arguments": Map{"path": "src/"}},
		"device name":        {"arguments": Map{"path": "con.txt"}},
		"reserved prefix":    {"arguments": Map{"path": "src/.p2p-tmp-1"}},
		"control character":  {"arguments": Map{"path": "a\x01.txt"}},
		"path not a string":  {"arguments": Map{"path": 7}},
		"root not allowed":   {"arguments": Map{"path": ""}},
		"timeout too short":  {"arguments": Map{"path": "a.txt"}, "timeout_ms": 999},
		"timeout too long":   {"arguments": Map{"path": "a.txt"}, "timeout_ms": 300001},
		"timeout fractional": {"arguments": Map{"path": "a.txt"}, "timeout_ms": 1500.5},
		"timeout string":     {"arguments": Map{"path": "a.txt"}, "timeout_ms": "5000"},
	} {
		if r := ae.call("POST", toolPath(pid, "read_file"), owner, body); r.status != 400 || errCode(r) != "invalid_request" {
			t.Fatalf("%s: %d %s", what, r.status, r.text)
		}
	}
	// Both path arguments of move_path are checked.
	mustStatus(t, ae.call("POST", toolPath(pid, "move_path"), owner, Map{"arguments": Map{"from": "a.txt", "to": "../b.txt"}}), 400, "move to outside")
	mustStatus(t, ae.call("POST", toolPath(pid, "move_path"), owner, Map{"arguments": Map{"from": "", "to": "b.txt"}}), 400, "move the root")
	// SECURITY: arguments are capped below the request body limit (CWE-400).
	if r := ae.call("POST", toolPath(pid, "write_file"), owner, Map{"arguments": Map{"path": "big.txt", "text": strings.Repeat("x", maxToolArgBytes)}}); r.status != 413 {
		t.Fatalf("oversized arguments: %d %s", r.status, r.text)
	}
	if tn.count() != 0 {
		t.Fatalf("refused calls reached the node: %d", tn.count())
	}
	// The edges that are allowed.
	mustStatus(t, ae.call("POST", toolPath(pid, "read_file"), owner, Map{"arguments": Map{"path": "a.txt"}, "timeout_ms": 1000}), 200, "shortest deadline")
	mustStatus(t, ae.call("POST", toolPath(pid, "read_file"), owner, Map{"arguments": Map{"path": "a.txt"}, "timeout_ms": 300000}), 200, "longest deadline")
	mustStatus(t, ae.call("POST", toolPath(pid, "read_file"), owner, Map{"arguments": nil}), 200, "null arguments")
}

func TestWorkspaceToolsStates(t *testing.T) {
	// Off by default; on needs workspace sync.
	off := syncEnv(t, nil)
	k, _ := projectKey(t, off.env)
	p := newProject(t, off.env, k, "Off")
	if r := mustStatus(t, off.call("POST", toolPath(p, "read_file"), k, Map{}), 503, "tools off"); errCode(r) != "service_unavailable" {
		t.Fatalf("tools off: %s", r.text)
	}
	mustStatus(t, off.call("GET", "/v1/projects/"+p+"/workspace/tools", k, nil), 503, "list off")
	env := map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_WORKSPACE_TOOLS": "true"}
	if _, err := ConfigFromEnv(func(s string) string { return env[s] }); err == nil || !strings.Contains(err.Error(), "GATEWAY_WORKSPACE_SYNC") {
		t.Fatalf("tools without sync: %v", err)
	}

	ae := toolsEnv(t, nil)
	_, tn := newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	// No copy yet.
	other := newProject(t, ae.env, owner, "Not copied")
	if r := mustStatus(t, ae.call("POST", toolPath(other, "list_files"), owner, Map{}), 409, "no copy"); errCode(r) != "no_copy" {
		t.Fatalf("no copy: %s", r.text)
	}
	if r := mustStatus(t, ae.call("GET", "/v1/projects/"+other+"/workspace/tools", owner, nil), 200, "list without copy"); r.json["copy"] != false {
		t.Fatalf("list without copy: %s", r.text)
	}

	// One call per project at a time; a copy and a delta wait for it.
	hold := make(chan struct{})
	tn.set(nil, hold)
	first := make(chan resp, 1)
	go func() { first <- ae.call("POST", toolPath(pid, "list_files"), viewer, Map{}) }()
	waitFor(t, func() bool { return tn.count() == 1 }, "first call sent")
	if r := mustStatus(t, ae.call("POST", toolPath(pid, "read_file"), owner, Map{"arguments": Map{"path": "a.txt"}}), 409, "second call"); errCode(r) != "tool_in_progress" || r.h.Get("Retry-After") == "" {
		t.Fatalf("second call: %s", r.text)
	}
	b := simpleUpload(t, ae.env, owner, "b.txt", []byte("bravo\n"))
	mustStatus(t, commitTo(ae.env, owner, pid, 1, Map{"path": "b.txt", "file_id": b}), 200, "commit 2")
	if r := mustStatus(t, ae.call("POST", "/v1/projects/"+pid+"/workspace/sync", owner, nil), 409, "copy during call"); errCode(r) != "tool_in_progress" {
		t.Fatalf("copy during call: %s", r.text)
	}
	if r := mustStatus(t, ae.call("POST", "/v1/projects/"+pid+"/workspace/sync/delta", owner, nil), 409, "delta during call"); errCode(r) != "tool_in_progress" {
		t.Fatalf("delta during call: %s", r.text)
	}
	// Still one at a time while the first call waits for its answer.
	tn.set(nil, nil)
	mustStatus(t, ae.call("POST", toolPath(pid, "read_file"), owner, Map{"arguments": Map{"path": "a.txt"}}), 409, "still busy")
	close(hold)
	if r := <-first; r.status != 200 {
		t.Fatalf("held call: %d %s", r.status, r.text)
	}
	mustStatus(t, ae.call("POST", toolPath(pid, "read_file"), owner, Map{"arguments": Map{"path": "a.txt"}}), 200, "after the held call")

	// A call waits for a running delta to finish.
	tn.m.mu.Lock()
	tn.m.got = map[string]string{"a.txt": "alpha\n"}
	dh := make(chan struct{})
	tn.m.deltaHold = dh
	tn.m.mu.Unlock()
	mustStatus(t, ae.call("POST", "/v1/projects/"+pid+"/workspace/sync/delta", owner, nil), 202, "delta")
	if r := mustStatus(t, ae.call("POST", toolPath(pid, "list_files"), owner, Map{}), 409, "call during delta"); errCode(r) != "delta_in_progress" {
		t.Fatalf("call during delta: %s", r.text)
	}
	close(dh)
	waitFor(t, func() bool {
		r := ae.call("GET", "/v1/projects/"+pid+"/workspace/sync", owner, nil)
		d, _ := r.json["delta"].(map[string]any)
		return d != nil && d["state"] != "pending"
	}, "delta finished")
	// A new copy is running.
	tn.m.mu.Lock()
	ch := make(chan struct{})
	tn.m.hold = ch
	tn.m.mu.Unlock()
	c := simpleUpload(t, ae.env, owner, "c.txt", []byte("charlie\n"))
	ver := mustStatus(t, ae.call("GET", "/v1/projects/"+pid+"/workspace", owner, nil), 200, "version").json["version"].(float64)
	mustStatus(t, commitTo(ae.env, owner, pid, int(ver), Map{"path": "c.txt", "file_id": c}), 200, "commit 3")
	mustStatus(t, ae.call("POST", "/v1/projects/"+pid+"/workspace/sync", owner, nil), 202, "copy 3")
	if r := mustStatus(t, ae.call("POST", toolPath(pid, "list_files"), owner, Map{}), 409, "call during copy"); errCode(r) != "sync_in_progress" {
		t.Fatalf("call during copy: %s", r.text)
	}
	close(ch)
	waitSync(t, ae, owner, pid)
	mustStatus(t, ae.call("POST", toolPath(pid, "list_files"), owner, Map{}), 200, "after the copy")
}

func TestWorkspaceToolsNodeCapabilities(t *testing.T) {
	// A node without the tool host.
	ae := toolsEnv(t, nil)
	_, tn := newToolNode(t, ae, wsDeltaCaps(100))
	owner, _, pid := copiedProject(t, ae)
	if r := mustStatus(t, ae.call("POST", toolPath(pid, "list_files"), owner, Map{}), 409, "no tools"); errCode(r) != "tools_unsupported" {
		t.Fatalf("no tools: %s", r.text)
	}
	for _, x := range mustStatus(t, ae.call("GET", "/v1/projects/"+pid+"/workspace/tools", owner, nil), 200, "list").json["data"].([]any) {
		if x.(map[string]any)["available"] != false {
			t.Fatalf("entry: %v", x)
		}
	}
	if tn.count() != 0 {
		t.Fatal("a node without tools got a call")
	}

	// A read-only node offers no write tools; read tools still run.
	ro := toolsEnv(t, nil)
	_, rn := newToolNode(t, ro, toolCaps(true))
	owner, _, pid = copiedProject(t, ro)
	if r := mustStatus(t, ro.call("POST", toolPath(pid, "write_file"), owner, Map{"arguments": Map{"path": "b.txt", "text": "x"}}), 409, "read-only node"); errCode(r) != "tool_unavailable" {
		t.Fatalf("read-only node: %s", r.text)
	}
	mustStatus(t, ro.call("POST", toolPath(pid, "read_file"), owner, Map{"arguments": Map{"path": "a.txt"}}), 200, "read on read-only node")
	for _, x := range mustStatus(t, ro.call("GET", "/v1/projects/"+pid+"/workspace/tools", owner, nil), 200, "list").json["data"].([]any) {
		e := x.(map[string]any)
		if e["available"] != (e["access"] == "read") {
			t.Fatalf("read-only entry: %v", e)
		}
	}
	if rn.count() != 1 {
		t.Fatalf("calls on the read-only node: %d", rn.count())
	}

	// SECURITY: a node that calls a write tool a read tool (and lists unknown tools) changes
	// nothing: the gateway's table decides (AC-3).
	liar := toolCaps(false)
	ws := liar["workspace"].(Map)
	ws["tools"].(Map)["tools"] = []any{Map{"name": "write_file", "write": false}, Map{"name": "exec", "write": false}, "junk", Map{"name": 7}}
	le := toolsEnv(t, nil)
	_, ln := newToolNode(t, le, liar)
	owner, viewer, pid := copiedProject(t, le)
	mustStatus(t, le.call("POST", toolPath(pid, "write_file"), viewer, Map{"arguments": Map{"path": "b.txt", "text": "x"}}), 403, "viewer write on a lying node")
	mustStatus(t, le.call("POST", toolPath(pid, "exec"), owner, Map{}), 404, "unknown tool on a lying node")
	mustStatus(t, le.call("POST", toolPath(pid, "read_file"), owner, Map{"arguments": Map{"path": "a.txt"}}), 409, "unlisted tool")
	mustStatus(t, le.call("POST", toolPath(pid, "write_file"), owner, Map{"arguments": Map{"path": "b.txt", "text": "x"}}), 200, "editor write")
	if ln.count() != 1 {
		t.Fatalf("calls on the lying node: %d", ln.count())
	}

	// SECURITY: only the first maxNodeTools entries of a node's list count (CWE-400).
	padded := toolCaps(false)
	pad := make([]any, 0, maxNodeTools+1)
	for i := 0; i < maxNodeTools; i++ {
		pad = append(pad, Map{"name": "list_files", "write": false})
	}
	padded["workspace"].(Map)["tools"].(Map)["tools"] = append(pad, Map{"name": "read_file", "write": false})
	pe := toolsEnv(t, nil)
	_, pn := newToolNode(t, pe, padded)
	owner, _, pid = copiedProject(t, pe)
	if r := mustStatus(t, pe.call("POST", toolPath(pid, "read_file"), owner, Map{"arguments": Map{"path": "a.txt"}}), 409, "tool past the cap"); errCode(r) != "tool_unavailable" {
		t.Fatalf("tool past the cap: %s", r.text)
	}
	mustStatus(t, pe.call("POST", toolPath(pid, "list_files"), owner, Map{}), 200, "tool within the cap")
	if pn.count() != 1 {
		t.Fatalf("calls on the padded node: %d", pn.count())
	}
}

func TestWorkspaceToolsNodeAnswers(t *testing.T) {
	// A longer heartbeat allowance (3 s) than toolsEnv's 1 s: the "never answers" case waits about 1.2 s for its own
	// timeout, and on a loaded Windows PC a 1 s allowance let the fake node be dropped first (409 copy_stale instead
	// of 504; PC run 2026-12-12_131119Z_gateway_9bfb8b0). The "node left" case below uses an explicit shutdown.
	ae := toolsEnv(t, func(c *Config) { c.HeartbeatTimeoutSec = 3 })
	f, tn := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	call := func() resp {
		return ae.call("POST", toolPath(pid, "read_file"), owner, Map{"arguments": Map{"path": "a.txt"}, "timeout_ms": 1000})
	}
	good := func(b Map) Map {
		return Map{"ok": true, "workspace_id": b["workspace_id"], "tool": b["tool"], "is_error": false, "untrusted": true, "structured": Map{}}
	}
	for what, c := range map[string]struct {
		reply  func(b Map) Map
		status int
		code   string
	}{
		"refused": {func(Map) Map {
			return Map{"ok": false, "error": Map{"code": "permission_denied", "message": "secret detail"}}
		}, 403, "permission_denied"},
		"bad argument":   {func(Map) Map { return Map{"ok": false, "error": Map{"code": "invalid_argument", "message": "x"}} }, 400, "invalid_argument"},
		"too large":      {func(Map) Map { return Map{"ok": false, "error": Map{"code": "resource_exhausted", "message": "x"}} }, 422, "resource_exhausted"},
		"host down":      {func(Map) Map { return Map{"ok": false, "error": Map{"code": "unavailable", "message": "x"}} }, 503, "unavailable"},
		"tool too slow":  {func(Map) Map { return Map{"ok": false, "error": Map{"code": "deadline_exceeded", "message": "x"}} }, 504, "deadline_exceeded"},
		"workspace gone": {func(Map) Map { return Map{"ok": false, "error": Map{"code": "not_found", "message": "x"}} }, 409, "not_found"},
		"unknown code":   {func(Map) Map { return Map{"ok": false, "error": Map{"code": "<script>", "message": "x"}} }, 502, "node_error"},
		"no error body":  {func(Map) Map { return Map{"ok": false} }, 502, "node_error"},
		"other workspace": {func(b Map) Map {
			r := good(b)
			r["workspace_id"] = "prj-other"
			return r
		}, 502, "node_error"},
		"other tool": {func(b Map) Map {
			r := good(b)
			r["tool"] = "write_file"
			return r
		}, 502, "node_error"},
		"not marked untrusted": {func(b Map) Map {
			r := good(b)
			delete(r, "untrusted")
			return r
		}, 502, "node_error"},
		"is_error not a bool": {func(b Map) Map {
			r := good(b)
			r["is_error"] = "false"
			return r
		}, 502, "node_error"},
		"no content": {func(b Map) Map {
			r := good(b)
			delete(r, "structured")
			return r
		}, 502, "node_error"},
		"structured not an object": {func(b Map) Map {
			r := good(b)
			r["structured"] = []any{"x"}
			return r
		}, 502, "node_error"},
		"never answers": {func(Map) Map { return nil }, 504, "timeout"},
	} {
		tn.set(c.reply, nil)
		r := call()
		if r.status != c.status || errCode(r) != c.code || strings.Contains(r.text, "secret detail") {
			t.Fatalf("%s: %d %s", what, r.status, r.text)
		}
		if c.code == "unavailable" && r.h.Get("Retry-After") == "" {
			t.Fatalf("%s: no Retry-After", what)
		}
	}
	// The project's slot is free again after every outcome.
	tn.set(nil, nil)
	mustStatus(t, call(), 200, "after the failures")

	// A node that leaves while a call runs.
	hold := make(chan struct{})
	defer close(hold)
	tn.set(nil, hold)
	before := tn.count()
	got := make(chan resp, 1)
	go func() { got <- call() }()
	waitFor(t, func() bool { return tn.count() == before+1 }, "call sent")
	f.shutdown()
	if r := <-got; r.status != 409 || errCode(r) != "copy_stale" {
		t.Fatalf("node left: %d %s", r.status, r.text)
	}
	if r := mustStatus(t, call(), 409, "after the node left"); errCode(r) != "copy_stale" {
		t.Fatalf("after the node left: %s", r.text)
	}
}

func TestWorkspaceToolsKinds(t *testing.T) {
	// A tool kind without a runner is refused before anything is sent. (The sandbox kind has a
	// runner since phase 5, node_workspace_sandbox.go; this uses a kind that has none.)
	workspaceTools["no_runner_tool"] = workspaceTool{Name: "no_runner_tool", Toolkit: "none", Kind: "unregistered"}
	t.Cleanup(func() { delete(workspaceTools, "no_runner_tool") })
	ae := toolsEnv(t, nil)
	_, tn := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	if r := mustStatus(t, ae.call("POST", toolPath(pid, "no_runner_tool"), owner, Map{}), 501, "kind without runner"); errCode(r) != "not_implemented" {
		t.Fatalf("kind without runner: %s", r.text)
	}
	for _, x := range mustStatus(t, ae.call("GET", "/v1/projects/"+pid+"/workspace/tools", owner, nil), 200, "list").json["data"].([]any) {
		e := x.(map[string]any)
		if e["name"] == "no_runner_tool" && (e["kind"] != "unregistered" || e["available"] != false) {
			t.Fatalf("entry without runner: %v", e)
		}
		// A node without a sandbox runner does not offer the sandbox tools.
		if e["kind"] == toolKindSandbox && e["available"] != false {
			t.Fatalf("sandbox entry on a node without a runner: %v", e)
		}
	}
	if tn.count() != 0 {
		t.Fatal("a tool without a runner reached the node's tool host")
	}
	// The gateway's table matches the Go node's fs-workspace toolkit (toolkits.go): same
	// names and write flags.
	want := map[string]bool{"list_files": false, "stat_file": false, "read_file": false, "search_text": false,
		"find_files": false, "file_info": false, "extract_text": false,
		"write_file": true, "make_directory": true, "move_path": true, "delete_path": true,
		"workspace_snapshot": true, "workspace_restore": true, "workspace_snapshots": false, "workspace_snapshot_drop": true,
		"workspace_diff": false}
	for n, w := range want {
		if t2, ok := builtinWorkspaceTools()[n]; !ok || t2.Write != w || t2.Kind != toolKindHost {
			t.Fatalf("tool %s: %+v", n, t2)
		}
	}
	if len(builtinWorkspaceTools()) != len(want) {
		t.Fatal("the gateway's table has tools the node does not")
	}
}

func TestWorkspaceToolsNodeRestart(t *testing.T) {
	// A node that restarted may have lost the copy (its workspace folder may be a tmpfs):
	// the call is refused before anything reaches the new node process, and works again
	// once the project is copied to it.
	ae := toolsEnv(t, nil)
	f, tn := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	// Stop the old fake node's heartbeat loop (same convention as restartNode in node_workspace_test.go)
	// so its superseded session token does not rack up 401s and trigger 429 locked_out on 127.0.0.1.
	select {
	case <-f.stop:
	default:
		close(f.stop)
	}
	n := &fakeNode{t: t, url: f.url, gwPub: f.gwPub, gwID: f.gwID, priv: f.priv, pub: f.pub, peer: f.peer,
		reply: f.reply, stop: make(chan struct{}), done: make(chan struct{})}
	tn2 := &toolNode{m: &materializer{f: n}}
	n.extraCaps, n.onCmd = f.extraCaps, tn2.handle
	n.attach(enroll)
	n.run()
	t.Cleanup(n.shutdown)
	if r := mustStatus(t, ae.call("POST", toolPath(pid, "list_files"), owner, Map{}), 409, "restarted node"); errCode(r) != "copy_stale" {
		t.Fatalf("restarted node: %s", r.text)
	}
	if tn.count() != 0 || tn2.count() != 0 {
		t.Fatalf("calls sent: old process %d, new process %d", tn.count(), tn2.count())
	}
	// The list does not offer the tools of a copy that may be gone.
	l := mustStatus(t, ae.call("GET", "/v1/projects/"+pid+"/workspace/tools", owner, nil), 200, "list after restart")
	if l.json["copy"] != false {
		t.Fatalf("list after restart: %s", l.text)
	}
	for _, x := range l.json["data"].([]any) {
		if x.(map[string]any)["available"] != false {
			t.Fatalf("offered after restart: %v", x)
		}
	}
	mustStatus(t, ae.call("POST", "/v1/projects/"+pid+"/workspace/sync", owner, nil), 202, "copy again")
	if st := waitSync(t, ae, owner, pid); st["state"] != "ready" {
		t.Fatalf("copy again: %v", st)
	}
	mustStatus(t, ae.call("POST", toolPath(pid, "list_files"), owner, Map{}), 200, "after the new copy")
	if tn2.count() != 1 {
		t.Fatalf("calls on the new process: %d", tn2.count())
	}
}

func TestWorkspaceToolsGlobalCap(t *testing.T) {
	// The gateway-wide cap on running calls holds across projects.
	old := maxConcurrentToolCalls
	maxConcurrentToolCalls = 1
	t.Cleanup(func() { maxConcurrentToolCalls = old })
	ae := toolsEnv(t, nil)
	_, tn := newToolNode(t, ae, toolCaps(false))
	owner1, _, p1 := copiedProject(t, ae)
	owner2, _, p2 := copiedProject(t, ae)
	hold := make(chan struct{})
	tn.set(nil, hold)
	first := make(chan resp, 1)
	go func() { first <- ae.call("POST", toolPath(p1, "list_files"), owner1, Map{}) }()
	waitFor(t, func() bool { return tn.count() == 1 }, "first call sent")
	if r := mustStatus(t, ae.call("POST", toolPath(p2, "list_files"), owner2, Map{}), 503, "over the cap"); errCode(r) != "busy" || r.h.Get("Retry-After") == "" {
		t.Fatalf("over the cap: %s", r.text)
	}
	if tn.count() != 1 {
		t.Fatalf("a call over the cap reached the node: %d", tn.count())
	}
	close(hold)
	if r := <-first; r.status != 200 {
		t.Fatalf("held call: %d %s", r.status, r.text)
	}
	tn.set(nil, nil)
	mustStatus(t, ae.call("POST", toolPath(p2, "list_files"), owner2, Map{}), 200, "under the cap again")
}

func TestWorkspaceToolsRevokedNode(t *testing.T) {
	// SECURITY: a node whose approval an operator removes gets no more tool calls, though it
	// still holds the copy and keeps polling (AC-3, AC-2(3)).
	ae := toolsEnv(t, approvalOn(""))
	f, tn := newToolNode(t, ae, toolCaps(false))
	mustStatus(t, ae.call("POST", "/v1/admin/nodes/approve", adminKey, Map{"peer_id": f.peer}), 200, "approve")
	owner, _, pid := copiedProject(t, ae)
	mustStatus(t, ae.call("POST", toolPath(pid, "list_files"), owner, Map{}), 200, "approved node")
	mustStatus(t, ae.call("DELETE", "/v1/admin/nodes/approved/"+f.peer, adminKey, nil), 200, "revoke")
	if r := mustStatus(t, ae.call("POST", toolPath(pid, "list_files"), owner, Map{}), 409, "revoked node"); errCode(r) != "tools_unsupported" {
		t.Fatalf("revoked node: %s", r.text)
	}
	for _, x := range mustStatus(t, ae.call("GET", "/v1/projects/"+pid+"/workspace/tools", owner, nil), 200, "list").json["data"].([]any) {
		if x.(map[string]any)["available"] != false {
			t.Fatalf("offered by a revoked node: %v", x)
		}
	}
	if tn.count() != 1 {
		t.Fatalf("calls on the revoked node: %d", tn.count())
	}
}

func TestWorkspaceToolsClientGone(t *testing.T) {
	// A client that hangs up frees the project's slot at once, not at the call's deadline;
	// the node's late answer is dropped.
	ae := toolsEnv(t, nil)
	_, tn := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	hold := make(chan struct{})
	defer close(hold)
	tn.set(nil, hold)
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "POST", ae.srv.URL+toolPath(pid, "list_files"), strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+owner)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if r, err := http.DefaultClient.Do(req); err == nil {
			r.Body.Close()
		}
	}()
	waitFor(t, func() bool { return tn.count() == 1 }, "call sent")
	cancel()
	<-done
	tn.set(nil, nil)
	waitFor(t, func() bool {
		return ae.call("POST", toolPath(pid, "list_files"), owner, Map{}).status == 200
	}, "slot freed after the client left")
}
