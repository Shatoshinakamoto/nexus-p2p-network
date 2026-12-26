// mcp_endpoint_test.go tests the remote MCP endpoint (mcp_endpoint.go): the MCP lifecycle and
// tools over Streamable HTTP, session binding and limits, every request check, access changes,
// cancellation and trust levels. The node is the fake attached node of node_workspace_tools_test.go.
//
// SECURITY: these tests guard the controls listed in mcp_endpoint.go: owner-bound sessions
// (CWE-639), re-authorization on every message (NIST AC-3, CWE-613), discovery and calls limited
// to authorized tools (OWASP LLM06), allow-listed input (CWE-20), browser origins refused
// (CWE-346), bounded sessions and calls (CWE-770) and trust levels (NIST AC-4).
package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func mcpEnv(t *testing.T, mod func(*Config)) *attachEnv {
	t.Helper()
	return toolsEnv(t, func(c *Config) {
		c.MCPEndpoint = true
		if mod != nil {
			mod(c)
		}
	})
}

// mcpClient is a minimal MCP client over the gateway's Streamable HTTP endpoint.
type mcpClient struct {
	t             *testing.T
	ae            *attachEnv
	key, pid, sid string
	query         string // "" or "?access=write"
	mu            sync.Mutex
	next          int
}

func newMCP(t *testing.T, ae *attachEnv, key, pid, query string) *mcpClient {
	return &mcpClient{t: t, ae: ae, key: key, pid: pid, query: query}
}

func (c *mcpClient) path() string { return "/v1/projects/" + c.pid + "/mcp" + c.query }

// raw posts body as is, with the MCP headers and any extra header pairs.
func (c *mcpClient) raw(body []byte, hdr ...string) resp {
	c.t.Helper()
	req, _ := http.NewRequest("POST", c.ae.srv.URL+c.path(), bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if c.sid != "" {
		req.Header.Set("Mcp-Session-Id", c.sid)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		if hdr[i+1] == "" {
			req.Header.Del(hdr[i])
		} else {
			req.Header.Set(hdr[i], hdr[i+1])
		}
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	var j Map
	json.Unmarshal(b, &j)
	return resp{r.StatusCode, j, string(b), r.Header}
}

// request sends a JSON-RPC request with a new numeric id.
func (c *mcpClient) request(method string, params any, hdr ...string) resp {
	c.t.Helper()
	c.mu.Lock()
	c.next++
	id := c.next
	c.mu.Unlock()
	m := Map{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		m["params"] = params
	}
	b, _ := json.Marshal(m)
	return c.raw(b, hdr...)
}

func (c *mcpClient) notify(method string, params any) resp {
	c.t.Helper()
	m := Map{"jsonrpc": "2.0", "method": method}
	if params != nil {
		m["params"] = params
	}
	b, _ := json.Marshal(m)
	return c.raw(b)
}

// initialize opens a session with version and sends notifications/initialized.
func (c *mcpClient) initialize(version string) Map {
	c.t.Helper()
	r := c.request("initialize", Map{"protocolVersion": version, "capabilities": Map{}, "clientInfo": Map{"name": "test", "version": "1"}})
	sid := r.h.Get("Mcp-Session-Id")
	if r.status != 200 || !mcpSessionIDRe.MatchString(sid) || r.json["result"] == nil {
		c.t.Fatalf("initialize: %d %s (session %q)", r.status, r.text, sid)
	}
	c.sid = sid
	if n := c.notify("notifications/initialized", nil); n.status != 202 || n.text != "" {
		c.t.Fatalf("initialized: %d %q", n.status, n.text)
	}
	return r.json["result"].(map[string]any)
}

func rpcResult(t *testing.T, r resp, what string) map[string]any {
	t.Helper()
	res, _ := r.json["result"].(map[string]any)
	if r.status != 200 || res == nil || r.json["jsonrpc"] != "2.0" {
		t.Fatalf("%s: %d %s", what, r.status, r.text)
	}
	return res
}

func rpcCode(r resp) float64 {
	e, _ := r.json["error"].(map[string]any)
	c, _ := e["code"].(float64)
	return c
}

func wantRPCError(t *testing.T, r resp, status int, code float64, what string) {
	t.Helper()
	if r.status != status || rpcCode(r) != code {
		t.Fatalf("%s: got %d %s, want %d with code %v", what, r.status, r.text, status, code)
	}
}

// toolResult reads a tools/call result: isError and the JSON in its text content.
func toolResult(t *testing.T, r resp, what string) (bool, map[string]any, map[string]any) {
	t.Helper()
	res := rpcResult(t, r, what)
	content, _ := res["content"].([]any)
	if len(content) != 1 || content[0].(map[string]any)["type"] != "text" {
		t.Fatalf("%s: content %v", what, res)
	}
	var body map[string]any
	if json.Unmarshal([]byte(content[0].(map[string]any)["text"].(string)), &body) != nil {
		t.Fatalf("%s: text is not JSON: %v", what, res)
	}
	isErr, _ := res["isError"].(bool)
	return isErr, body, res
}

func toolNames(t *testing.T, r resp) []string {
	t.Helper()
	var out []string
	for _, x := range rpcResult(t, r, "tools/list")["tools"].([]any) {
		out = append(out, x.(map[string]any)["name"].(string))
	}
	return out
}

func TestMCPEndpointFlow(t *testing.T) {
	ae := mcpEnv(t, nil)
	_, tn := newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)

	// A viewer's read session.
	c := newMCP(t, ae, viewer, pid, "")
	res := c.initialize("2025-06-18")
	info, _ := res["serverInfo"].(map[string]any)
	caps, _ := res["capabilities"].(map[string]any)
	if res["protocolVersion"] != "2025-06-18" || info["name"] != "p2p-ai-gateway" || caps["tools"] == nil ||
		!strings.Contains(res["instructions"].(string), "untrusted") {
		t.Fatalf("initialize result: %v", res)
	}
	if r := rpcResult(t, c.request("ping", nil), "ping"); len(r) != 0 {
		t.Fatalf("ping: %v", r)
	}
	list := c.request("tools/list", nil)
	eq(t, strings.Join(toolNames(t, list), ","), "compose_check,extract_text,file_info,find_definition,find_files,list_files,read_file,search_text,sec_scan,stat_file,workspace_diff,workspace_snapshots", "read tools")
	for _, x := range rpcResult(t, list, "tools/list")["tools"].([]any) {
		tool := x.(map[string]any)
		ann, _ := tool["annotations"].(map[string]any)
		if tool["description"] == "" || tool["inputSchema"].(map[string]any)["type"] != "object" || ann["readOnlyHint"] != true {
			t.Fatalf("tool: %v", tool)
		}
	}

	// A read call reaches the node with the arguments; the result is text JSON and structured.
	isErr, body, raw := toolResult(t, c.request("tools/call", Map{"name": "read_file", "arguments": Map{"path": "a.txt"}}), "read_file")
	if isErr || raw["structuredContent"] == nil || tn.count() != 1 || tn.last()["tool"] != "read_file" ||
		tn.last()["arguments"].(map[string]any)["path"] != "a.txt" || body == nil {
		t.Fatalf("read_file: %v (node calls %d)", raw, tn.count())
	}

	// SECURITY: a write tool does not exist in a read session (protocol error, nothing sent).
	wantRPCError(t, c.request("tools/call", Map{"name": "write_file", "arguments": Map{"path": "b.txt", "text": "x"}}), 200, rpcInvalidParams, "write in a read session")
	wantRPCError(t, c.request("tools/call", Map{"name": "rm -rf /"}), 200, rpcInvalidParams, "not a tool")
	wantRPCError(t, c.request("resources/list", nil), 200, rpcMethodNotFound, "unknown method")
	// SECURITY: only host-kind workspace tools: another kind (such as the sandbox runner's) is
	// neither listed nor callable here.
	probe := workspaceTools["list_files"]
	probe.Name, probe.Kind = "sandbox_probe", toolKindSandbox
	workspaceTools["sandbox_probe"] = probe
	t.Cleanup(func() { delete(workspaceTools, "sandbox_probe") })
	eq(t, strings.Join(toolNames(t, c.request("tools/list", nil)), ","), "compose_check,extract_text,file_info,find_definition,find_files,list_files,read_file,search_text,sec_scan,stat_file,workspace_diff,workspace_snapshots", "tools with another kind present")
	wantRPCError(t, c.request("tools/call", Map{"name": "sandbox_probe"}), 200, rpcInvalidParams, "tool of another kind")
	eq(t, tn.count(), 1, "node calls after refusals")

	// A viewer cannot open a write session.
	if r := newMCP(t, ae, viewer, pid, "?access=write").request("initialize", Map{"protocolVersion": "2025-06-18"}); r.status != 403 || r.h.Get("Mcp-Session-Id") != "" {
		t.Fatalf("viewer write session: %d %s", r.status, r.text)
	}

	// The owner's write session lists and runs write tools, marked destructive.
	wc := newMCP(t, ae, owner, pid, "?access=write")
	wc.initialize("2025-06-18")
	wl := wc.request("tools/list", nil)
	eq(t, strings.Join(toolNames(t, wl), ","), "apply_patch,compose_check,delete_path,extract_text,file_info,find_definition,find_files,git_commit,list_files,make_directory,move_path,read_file,replace_in_file,search_text,sec_scan,stat_file,workspace_diff,workspace_restore,workspace_snapshot,workspace_snapshot_drop,workspace_snapshots,write_file", "write session tools")
	for _, x := range rpcResult(t, wl, "tools/list")["tools"].([]any) {
		tool := x.(map[string]any)
		ann := tool["annotations"].(map[string]any)
		if w := workspaceTools[tool["name"].(string)].Write; ann["readOnlyHint"] != !w || ann["destructiveHint"] != w {
			t.Fatalf("annotations: %v", tool)
		}
	}
	if isErr, _, raw := toolResult(t, wc.request("tools/call", Map{"name": "write_file", "arguments": Map{"path": "b.txt", "text": "beta"}}), "write_file"); isErr || tn.last()["tool"] != "write_file" {
		t.Fatalf("write_file: %v", raw)
	}

	// DELETE ends the session; its id then gets 404 (the client initializes again).
	del := func(cl *mcpClient) int {
		req, _ := http.NewRequest("DELETE", ae.srv.URL+cl.path(), nil)
		req.Header.Set("Authorization", "Bearer "+cl.key)
		req.Header.Set("Mcp-Session-Id", cl.sid)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	eq(t, del(c), 204, "delete")
	wantRPCError(t, c.request("ping", nil), 404, rpcInvalidRequest, "ping after delete")
	eq(t, del(c), 404, "delete again")
	eq(t, ae.gw.mcp.count(), 1, "sessions left")
}

func TestMCPEndpointVersions(t *testing.T) {
	ae := mcpEnv(t, nil)
	newToolNode(t, ae, toolCaps(false))
	_, viewer, pid := copiedProject(t, ae)

	old := newMCP(t, ae, viewer, pid, "")
	eq(t, old.initialize("2025-03-26")["protocolVersion"], any("2025-03-26"), "older version kept")
	_, _, raw := toolResult(t, old.request("tools/call", Map{"name": "list_files"}), "list_files 2025-03-26")
	if _, has := raw["structuredContent"]; has {
		t.Fatalf("structuredContent before 2025-06-18: %v", raw)
	}
	eq(t, newMCP(t, ae, viewer, pid, "").initialize("2099-01-01")["protocolVersion"], any("2025-06-18"), "unknown version")
	c := newMCP(t, ae, viewer, pid, "")
	c.initialize("2025-06-18")
	rpcResult(t, c.request("ping", nil, "MCP-Protocol-Version", "2025-06-18"), "matching version header")
	wantRPCError(t, c.request("ping", nil, "MCP-Protocol-Version", "2025-03-26"), 400, rpcInvalidRequest, "other version header")
	wantRPCError(t, newMCP(t, ae, viewer, pid, "").request("initialize", Map{"capabilities": Map{}}), 200, rpcInvalidParams, "no protocolVersion")
	wantRPCError(t, newMCP(t, ae, viewer, pid, "").request("initialize", nil), 200, rpcInvalidParams, "no params")
	// The 2026-07-28 era's server/discover probe is refused without a session, so clients fall back to initialize.
	wantRPCError(t, newMCP(t, ae, viewer, pid, "").request("server/discover", Map{}), 400, rpcInvalidRequest, "discover probe")
}

func TestMCPEndpointRequestChecks(t *testing.T) {
	// Off by default, and refused at start-up without workspace tools.
	off := setup(t, nil)
	k, _ := projectKey(t, off)
	p := newProject(t, off, k, "Off")
	if r := off.call("POST", "/v1/projects/"+p+"/mcp", k, Map{"jsonrpc": "2.0", "id": 1, "method": "ping"}, "Content-Type", "application/json"); r.status != 503 {
		t.Fatalf("endpoint off: %d %s", r.status, r.text)
	}
	env := map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_MCP_ENDPOINT": "on"}
	if _, err := ConfigFromEnv(func(s string) string { return env[s] }); err == nil || !strings.Contains(err.Error(), "GATEWAY_WORKSPACE_TOOLS") {
		t.Fatalf("endpoint without tools: %v", err)
	}
	if c, _ := ConfigFromEnv(func(s string) string { return map[string]string{"GATEWAY_ADMIN_KEY": adminKey}[s] }); c.MCPEndpoint {
		t.Fatal("MCP endpoint on by default")
	}

	ae := mcpEnv(t, nil)
	_, tn := newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	outsider, _ := projectKey(t, ae.env)
	c := newMCP(t, ae, viewer, pid, "")
	c.initialize("2025-06-18")

	// HTTP-level checks.
	ping := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	for _, x := range []struct {
		what   string
		status int
		hdr    []string
	}{
		{"browser origin", 403, []string{"Origin", "https://evil.example"}},
		{"text/plain", 415, []string{"Content-Type", "text/plain"}},
		{"no content type", 415, []string{"Content-Type", ""}},
		{"accepts only HTML", 406, []string{"Accept", "text/html"}},
		{"no key", 401, []string{"Authorization", ""}},
	} {
		if r := c.raw(ping, x.hdr...); r.status != x.status {
			t.Fatalf("%s: %d %s", x.what, r.status, r.text)
		}
	}
	for _, q := range []string{"?access=admin", "?access=read&access=write", "?debug=1"} {
		bad := newMCP(t, ae, viewer, pid, q)
		bad.sid = c.sid
		if r := bad.raw(ping); r.status != 400 {
			t.Fatalf("query %s: %d %s", q, r.status, r.text)
		}
	}
	if r := ae.call("GET", c.path(), viewer, nil); r.status != 405 || r.h.Get("Allow") != "POST, DELETE" {
		t.Fatalf("GET: %d %s %v", r.status, r.text, r.h)
	}
	big := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"` + strings.Repeat("a", int(ae.gw.Cfg.MaxBodyBytes)) + `"}}`)
	eq(t, c.raw(big).status, 413, "body over the cap")

	// JSON-RPC checks.
	for _, x := range []struct {
		what   string
		body   string
		status int
		code   float64
	}{
		{"batch", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, 400, rpcInvalidRequest},
		{"not JSON", `{"jsonrpc":`, 400, rpcParseError},
		{"two messages", `{"jsonrpc":"2.0","id":1,"method":"ping"} {"jsonrpc":"2.0","id":2,"method":"ping"}`, 400, rpcParseError},
		{"unknown field", `{"jsonrpc":"2.0","id":1,"method":"ping","extra":1}`, 400, rpcParseError},
		{"version 1.0", `{"jsonrpc":"1.0","id":1,"method":"ping"}`, 400, rpcInvalidRequest},
		{"null id", `{"jsonrpc":"2.0","id":null,"method":"ping"}`, 400, rpcInvalidRequest},
		{"object id", `{"jsonrpc":"2.0","id":{"a":1},"method":"ping"}`, 400, rpcInvalidRequest},
		{"fraction id", `{"jsonrpc":"2.0","id":1.5,"method":"ping"}`, 400, rpcInvalidRequest},
		{"long id", `{"jsonrpc":"2.0","id":"` + strings.Repeat("i", 129) + `","method":"ping"}`, 400, rpcInvalidRequest},
		{"a response", `{"jsonrpc":"2.0","id":1,"result":{}}`, 400, rpcInvalidRequest},
		{"no method", `{"jsonrpc":"2.0","id":1}`, 400, rpcInvalidRequest},
		{"request with result", `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`, 400, rpcInvalidRequest},
	} {
		wantRPCError(t, c.raw([]byte(x.body)), x.status, x.code, x.what)
	}
	// A string id is echoed as is.
	if r := c.raw([]byte(`{"jsonrpc":"2.0","id":"req-7","method":"ping"}`)); r.status != 200 || r.json["id"] != "req-7" {
		t.Fatalf("string id: %s", r.text)
	}

	// Session checks.
	noSession := newMCP(t, ae, viewer, pid, "")
	wantRPCError(t, noSession.request("ping", nil), 400, rpcInvalidRequest, "no session header")
	noSession.sid = "mcp_" + strings.Repeat("0", 32)
	wantRPCError(t, noSession.request("ping", nil), 404, rpcInvalidRequest, "unknown session")
	noSession.sid = "not-a-session"
	wantRPCError(t, noSession.request("ping", nil), 404, rpcInvalidRequest, "malformed session")
	wantRPCError(t, c.request("initialize", Map{"protocolVersion": "2025-06-18"}), 400, rpcInvalidRequest, "initialize inside a session")
	wantRPCError(t, newMCP(t, ae, viewer, pid, "").raw([]byte(`{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)), 400, rpcInvalidRequest, "initialize as a notification")
	// SECURITY: the session id is bound to its key, project and access; misuse gets 404 and
	// does not end the owner's session (CWE-639).
	stolen := newMCP(t, ae, owner, pid, "")
	stolen.sid = c.sid
	wantRPCError(t, stolen.request("ping", nil), 404, rpcInvalidRequest, "another key")
	other := newProject(t, ae.env, viewer, "Other")
	elsewhere := newMCP(t, ae, viewer, other, "")
	elsewhere.sid = c.sid
	wantRPCError(t, elsewhere.request("ping", nil), 404, rpcInvalidRequest, "another project")
	upgraded := newMCP(t, ae, viewer, pid, "?access=write")
	upgraded.sid = c.sid
	wantRPCError(t, upgraded.request("ping", nil), 404, rpcInvalidRequest, "another access")
	if r := newMCP(t, ae, outsider, pid, "").request("initialize", Map{"protocolVersion": "2025-06-18"}); r.status != 404 {
		t.Fatalf("non-member initialize: %d %s", r.status, r.text)
	}
	rpcResult(t, c.request("ping", nil), "owner's session still works")

	// Params checks.
	wantRPCError(t, c.request("tools/list", Map{"cursor": "abc"}), 200, rpcInvalidParams, "cursor")
	wantRPCError(t, c.request("tools/list", "x"), 200, rpcInvalidParams, "list params not an object")
	wantRPCError(t, c.request("tools/call", nil), 200, rpcInvalidParams, "call without params")
	for _, args := range []any{Map{"path": "../../etc/passwd"}, "not an object", Map{"path": ".p2p-tmp-x"}} {
		isErr, body, _ := toolResult(t, c.request("tools/call", Map{"name": "read_file", "arguments": args}), "bad arguments")
		if e, _ := body["error"].(map[string]any); !isErr || e["code"] != "invalid_arguments" {
			t.Fatalf("arguments %v: %v", args, body)
		}
	}
	eq(t, tn.count(), 0, "node calls after every refusal")
}

func TestMCPEndpointAccessChanges(t *testing.T) {
	ae := mcpEnv(t, nil)
	_, tn := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	editor, editorID := projectKey(t, ae.env)
	mustStatus(t, ae.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{editorID: "editor"}}), 200, "editor")
	c := newMCP(t, ae, editor, pid, "?access=write")
	c.initialize("2025-06-18")

	// Downgraded to viewer: write tools leave the list and a write call is refused (CWE-613).
	mustStatus(t, ae.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{editorID: "viewer"}}), 200, "downgrade")
	eq(t, strings.Join(toolNames(t, c.request("tools/list", nil)), ","), "compose_check,extract_text,file_info,find_definition,find_files,list_files,read_file,search_text,sec_scan,stat_file,workspace_diff,workspace_snapshots", "tools after downgrade")
	isErr, body, _ := toolResult(t, c.request("tools/call", Map{"name": "write_file", "arguments": Map{"path": "b.txt", "text": "x"}}), "write after downgrade")
	if e, _ := body["error"].(map[string]any); !isErr || e["code"] != "forbidden_role" || tn.count() != 0 {
		t.Fatalf("write after downgrade: %v (node calls %d)", body, tn.count())
	}
	rpcResult(t, c.request("tools/call", Map{"name": "list_files"}), "read after downgrade")
	eq(t, tn.count(), 1, "node calls")

	// Removed from the project: the session ends.
	mustStatus(t, ae.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{editorID: nil}}), 200, "remove")
	wantRPCError(t, c.request("tools/list", nil), 404, rpcInvalidRequest, "removed member")
	eq(t, ae.gw.mcp.count(), 0, "sessions after removal")

	// Deleted key: authentication fails before any session lookup.
	oc := newMCP(t, ae, owner, pid, "")
	oc.initialize("2025-06-18")
	ownerID := keyIDOf(t, ae, owner)
	mustStatus(t, ae.call("DELETE", "/v1/admin/keys/"+ownerID, adminKey, nil), 200, "delete key")
	eq(t, oc.request("ping", nil).status, 401, "deleted key")
}

// keyIDOf finds a key's id from its secret in the key store.
func keyIDOf(t *testing.T, ae *attachEnv, secret string) string {
	t.Helper()
	ae.gw.Keys.mu.Lock()
	id := ae.gw.Keys.byHash[sha256Hex([]byte(secret))]
	ae.gw.Keys.mu.Unlock()
	if id == "" {
		t.Fatal("key not found")
	}
	return id
}

func TestMCPEndpointRateLimit(t *testing.T) {
	ae := mcpEnv(t, nil)
	newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	r := mustStatus(t, ae.call("POST", "/v1/admin/keys", adminKey, Map{"name": "slow", "rps": 1}), 201, "slow key")
	slow, slowID := r.json["key"].(string), r.json["id"].(string)
	mustStatus(t, ae.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{slowID: "viewer"}}), 200, "member")
	c := newMCP(t, ae, slow, pid, "")
	statuses := []int{}
	for i := 0; i < 4; i++ {
		statuses = append(statuses, c.request("initialize", Map{"protocolVersion": "2025-06-18"}).status)
	}
	// SECURITY: every MCP message counts against the key's rate limit (OWASP API4).
	if statuses[len(statuses)-1] != 429 {
		t.Fatalf("statuses over the rate limit: %v", statuses)
	}
}

func TestMCPEndpointSessionLimits(t *testing.T) {
	ae := mcpEnv(t, nil)
	newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	setVar(t, &mcpMaxPerKey, 2)
	setVar(t, &mcpMaxSessions, 3)
	setVar(t, &mcpIdleTTL, 30*time.Minute)
	setVar(t, &mcpMaxAge, 45*time.Minute)
	// A fake clock, read by the store under its own lock.
	var clockMu sync.Mutex
	clock := time.Now()
	advance := func(d time.Duration) {
		clockMu.Lock()
		clock = clock.Add(d)
		clockMu.Unlock()
	}
	ae.gw.mcp.mu.Lock()
	ae.gw.mcp.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clock
	}
	ae.gw.mcp.mu.Unlock()

	// A key's least recently used session ends when it opens one more than allowed.
	a, b, c := newMCP(t, ae, viewer, pid, ""), newMCP(t, ae, viewer, pid, ""), newMCP(t, ae, viewer, pid, "")
	a.initialize("2025-06-18")
	advance(time.Second)
	b.initialize("2025-06-18")
	advance(time.Second)
	rpcResult(t, a.request("ping", nil), "a used again") // a is now the most recently used
	advance(time.Second)
	c.initialize("2025-06-18")
	wantRPCError(t, b.request("ping", nil), 404, rpcInvalidRequest, "least recently used session ended")
	rpcResult(t, a.request("ping", nil), "a kept")
	rpcResult(t, c.request("ping", nil), "c kept")

	// The gateway cap: no session of another key is ended for a new one.
	newMCP(t, ae, owner, pid, "").initialize("2025-06-18")
	if r := newMCP(t, ae, owner, pid, "").request("initialize", Map{"protocolVersion": "2025-06-18"}); r.status != 503 || r.h.Get("Retry-After") == "" {
		t.Fatalf("over the gateway cap: %d %s", r.status, r.text)
	}
	eq(t, ae.gw.mcp.count(), 3, "sessions at the cap")

	// Idle and absolute lifetimes.
	ae.gw.mcp.closeAll()
	x, y := newMCP(t, ae, viewer, pid, ""), newMCP(t, ae, viewer, pid, "")
	x.initialize("2025-06-18")
	y.initialize("2025-06-18")
	advance(mcpIdleTTL - time.Second)
	rpcResult(t, x.request("ping", nil), "x before its idle time")
	advance(2 * time.Second)
	wantRPCError(t, y.request("ping", nil), 404, rpcInvalidRequest, "y idle")
	rpcResult(t, x.request("ping", nil), "x in use")
	advance(mcpMaxAge - mcpIdleTTL) // x is used often but now older than mcpMaxAge
	wantRPCError(t, x.request("ping", nil), 404, rpcInvalidRequest, "x past its maximum age")
	eq(t, ae.gw.mcp.count(), 0, "sessions after expiry")
	// Expired sessions that nobody used again do not count against the caps.
	for i := 0; i < 3; i++ {
		newMCP(t, ae, owner, pid, "").initialize("2025-06-18")
	}
	advance(mcpIdleTTL)
	newMCP(t, ae, viewer, pid, "").initialize("2025-06-18")
	eq(t, ae.gw.mcp.count(), 1, "expired sessions removed on create")
}

func TestMCPEndpointStore(t *testing.T) {
	m := newMCPStore()
	s := &mcpSession{ID: "mcp_" + strings.Repeat("a", 32), KeyID: "k", ProjectID: "p", Access: "read"}
	if err := m.create(s); err != nil {
		t.Fatal(err)
	}
	setVar(t, &mcpMaxInflight, 2)
	var cancelled []string
	cancel := func(id string) func() { return func() { cancelled = append(cancelled, id) } }
	if !m.begin(s, "1", cancel("1")) || m.begin(s, "1", cancel("dup")) || !m.begin(s, "2", cancel("2")) || m.begin(s, "3", cancel("3")) {
		t.Fatal("in-flight rules: one per request id, at most mcpMaxInflight")
	}
	m.cancel(s, `"unknown"`)
	m.cancel(s, "1")
	eq(t, strings.Join(cancelled, ","), "1", "cancel one")
	m.end(s, "1")
	if !m.begin(s, "3", cancel("3")) {
		t.Fatal("a slot is free after end")
	}
	m.closeAll()
	eq(t, m.count(), 0, "closeAll")
	gone := &mcpSession{ID: "mcp_" + strings.Repeat("b", 32), KeyID: "k", ProjectID: "p", Access: "read"}
	if err := m.create(gone); err != nil {
		t.Fatal(err)
	}
	m.remove(gone.ID)
	if m.begin(gone, "1", cancel("gone")) {
		t.Fatal("a call began on an ended session")
	}
	if len(cancelled) != 3 || m.begin(s, "4", cancel("4")) {
		t.Fatalf("closeAll cancels calls in flight and refuses new ones: %v", cancelled)
	}
	for id, want := range map[string]bool{`1`: true, `-12`: true, `"x"`: true, `1.5`: false, `1e3`: false, `null`: false,
		`true`: false, `{}`: false, `"` + strings.Repeat("y", 129) + `"`: false, `1234567890123456789`: false} {
		eq(t, validRPCID(json.RawMessage(id)), want, "id "+id)
	}
}

func TestMCPEndpointCancel(t *testing.T) {
	ae := mcpEnv(t, nil)
	_, tn := newToolNode(t, ae, toolCaps(false))
	_, viewer, pid := copiedProject(t, ae)
	hold := make(chan struct{})
	tn.mu.Lock()
	tn.hold = hold
	tn.mu.Unlock()
	defer close(hold)
	c := newMCP(t, ae, viewer, pid, "")
	c.initialize("2025-06-18")
	done := make(chan resp, 1)
	go func() {
		done <- c.raw([]byte(`{"jsonrpc":"2.0","id":"slow-1","method":"tools/call","params":{"name":"list_files"}}`))
	}()
	waitUntil(t, "the call on the node", func() bool { return tn.count() == 1 })
	// A cancel of another request id changes nothing; the right one ends the call.
	eq(t, c.notify("notifications/cancelled", Map{"requestId": "other"}).status, 202, "cancel other")
	select {
	case r := <-done:
		t.Fatalf("call ended by another id's cancel: %s", r.text)
	case <-time.After(100 * time.Millisecond):
	}
	eq(t, c.notify("notifications/cancelled", Map{"requestId": "slow-1", "reason": "user"}).status, 202, "cancel")
	r := within(t, done, func() {}, "cancelled call")
	if rpcCode(r) != rpcCancelled || r.json["id"] != "slow-1" {
		t.Fatalf("cancelled call: %s", r.text)
	}
	eq(t, c.notify("notifications/whatever", nil).status, 202, "unknown notification ignored")
}

func TestMCPEndpointTrust(t *testing.T) {
	// SECURITY: tool arguments go only to a copy node at the session's level (NIST AC-4).
	ae := mcpEnv(t, nil)
	_, tn := newToolNode(t, ae, toolCaps(false))
	_, viewer, pid := copiedProject(t, ae)
	strict := newMCP(t, ae, viewer, pid, "")
	r := strict.request("initialize", Map{"protocolVersion": "2025-06-18"}, "X-P2P-Trust", "private")
	strict.sid = r.h.Get("Mcp-Session-Id")
	isErr, body, _ := toolResult(t, strict.request("tools/call", Map{"name": "list_files"}), "private session")
	if e, _ := body["error"].(map[string]any); !isErr || e["code"] != "no_eligible_node" || tn.count() != 0 {
		t.Fatalf("private session on a trusted node: %v", body)
	}
	if r := newMCP(t, ae, viewer, pid, "").request("initialize", Map{"protocolVersion": "2025-06-18"}, "X-P2P-Trust", "secret"); r.status != 400 {
		t.Fatalf("bad trust header: %d", r.status)
	}
	c := newMCP(t, ae, viewer, pid, "")
	c.initialize("2025-06-18")
	rpcResult(t, c.request("tools/call", Map{"name": "list_files"}), "trusted session")
	eq(t, tn.count(), 1, "node calls")
	// A header raises one call's level; an admin lowering the node stops the next calls.
	isErr, body, _ = toolResult(t, c.request("tools/call", Map{"name": "list_files"}, "X-P2P-Trust", "private"), "raised call")
	if e, _ := body["error"].(map[string]any); !isErr || e["code"] != "no_eligible_node" {
		t.Fatalf("raised call: %v", body)
	}
	attachedNodes(ae.gw)[0].SetTrust(TrustPublic)
	isErr, body, _ = toolResult(t, c.request("tools/call", Map{"name": "list_files"}), "lowered node")
	if e, _ := body["error"].(map[string]any); !isErr || e["code"] != "no_eligible_node" || tn.count() != 1 {
		t.Fatalf("lowered node: %v (node calls %d)", body, tn.count())
	}
}

func TestMCPEndpointClose(t *testing.T) {
	ae := mcpEnv(t, nil)
	newToolNode(t, ae, toolCaps(false))
	_, viewer, pid := copiedProject(t, ae)
	newMCP(t, ae, viewer, pid, "").initialize("2025-06-18")
	eq(t, ae.gw.mcp.count(), 1, "sessions")
	ae.gw.mcp.closeAll() // what Gateway.Close does first
	eq(t, ae.gw.mcp.count(), 0, "sessions after close")
}
