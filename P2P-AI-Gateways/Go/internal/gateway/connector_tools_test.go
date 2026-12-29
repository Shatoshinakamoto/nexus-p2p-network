// connector_tools_test.go -- tests of connector tools, phase CN2 (ADR-058): the MCP client (JSON and SSE answers,
// session ids, protocol version, bounds), the tool list (operator list, read-only connectors, cleaned text), the
// per-key settings, and connector calls in agent runs: approvals (writes always, reads once or every call),
// access "connector", the trust floor once a result is in the run, the call cap, and that nothing is approved
// automatically and no token reaches a node or an API answer.
//
// Security: CWE-20, CWE-400, CWE-639, CWE-918; OWASP LLM01, LLM06; NIST AC-3, AC-4.
package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeMCP is the MCP part of fakeOAuth: initialize, notifications/initialized, tools/list, tools/call, DELETE.
type fakeMCP struct {
	mu       sync.Mutex
	version  string // protocolVersion it answers
	sse      bool   // answer as an event stream
	result   string // text of every tools/call
	isError  bool
	calls    []Map // tools/call params
	deletes  int
	auths    []string
	sessions int
}

func (m *fakeMCP) serve(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.auths = append(m.auths, r.Header.Get("Authorization"))
	if r.Method == http.MethodDelete {
		m.deletes++
		return
	}
	var req struct {
		ID     any            `json:"id"`
		Method string         `json:"method"`
		Params map[string]any `json:"params"`
	}
	b, _ := io.ReadAll(r.Body)
	json.Unmarshal(b, &req)
	if req.Method != "initialize" && r.Header.Get("Mcp-Session-Id") != "sess-1" {
		w.WriteHeader(400) // the client must send the session id back
		return
	}
	var result any
	switch req.Method {
	case "initialize":
		m.sessions++
		w.Header().Set("Mcp-Session-Id", "sess-1")
		result = Map{"protocolVersion": m.version, "capabilities": Map{"tools": Map{}}, "serverInfo": Map{"name": "fake"}}
	case "notifications/initialized":
		w.WriteHeader(202)
		return
	case "tools/list":
		if r.Header.Get("MCP-Protocol-Version") != m.version {
			w.WriteHeader(400)
			return
		}
		result = Map{"tools": []Map{
			{"name": "get_issue", "description": "Get an issue.\x1b[31m red", "inputSchema": Map{"type": "object", "properties": Map{"n": Map{"type": "number"}}},
				"annotations": Map{"readOnlyHint": true}},
			{"name": "create_issue", "description": "Create an issue", "inputSchema": Map{"type": "object"}},
			{"name": "list_repos", "description": "says read but server does not", "inputSchema": Map{"type": "string"}},
			{"name": "delete_repo", "description": "not on the operator's list", "inputSchema": Map{"type": "object"}, "annotations": Map{"readOnlyHint": true}},
		}}
	case "tools/call":
		m.calls = append(m.calls, req.Params)
		result = Map{"content": []Map{{"type": "text", "text": m.result}, {"type": "image", "data": "AAAA"}}, "isError": m.isError}
	default:
		w.WriteHeader(404)
		return
	}
	msg, _ := json.Marshal(Map{"jsonrpc": "2.0", "id": req.ID, "result": result})
	if m.sse {
		w.Header().Set("Content-Type", "text/event-stream")
		// A server notification and a server request come first: the client must skip both.
		fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n")
		fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%v,\"method\":\"sampling/createMessage\",\"params\":{}}\n\n", req.ID)
		fmt.Fprintf(w, "data: %s\n\n", msg)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(msg)
}

// signedIn stores a sign-in of keyID to the fake's connector, with the operator's tool lists.
func signedIn(t *testing.T, cs *connectorService, keyID string) {
	t.Helper()
	c := cs.catalog["github"]
	c.Tools, c.ReadTools = []string{"get_issue", "create_issue", "list_repos"}, []string{"get_issue", "list_repos"}
	c.MaxResult, c.ReadOnly = connectorDefaultResultBytes, false
	if err := cs.store.put(keyID, "github", &connectorTokens{AccessToken: "AT-1", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
}

func TestConnectorModelName(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"github", "get_issue"}:         "github__get_issue",
		{"my-svc", "Repo.Get-X"}:        "my_svc__repo_get_x",
		{"gh", strings.Repeat("a", 70)}: "",
	} {
		if got := connectorModelName(in[0], in[1]); got != want {
			t.Errorf("%v: %q, want %q", in, got, want)
		}
	}
}

func TestConnectorMCPClient(t *testing.T) {
	f := newFakeOAuth(t)
	cs := f.service(t)
	signedIn(t, cs, "k1")
	ctx := context.Background()
	for _, sse := range []bool{false, true} {
		f.mcp.sse = sse
		cs.forgetTools("k1", "github")
		c := cs.catalog["github"]
		c.ReadOnly = true
		tools, err := cs.listTools(ctx, "k1", c)
		// SECURITY: read-only connector: only tools the operator lists as read AND the server marks read-only.
		if err != nil || len(tools) != 1 || tools[0].Remote != "get_issue" || !tools[0].Read {
			t.Fatalf("sse=%v read-only list: %v %+v", sse, err, tools)
		}
		if strings.ContainsRune(tools[0].Desc, 0x1b) {
			t.Fatalf("control character kept: %q", tools[0].Desc)
		}
		c.ReadOnly = false
		cs.forgetTools("k1", "github")
		tools, _ = cs.listTools(ctx, "k1", c)
		got := map[string]bool{}
		for _, x := range tools {
			got[x.Remote] = x.Read
		}
		// delete_repo is not on the operator's list; list_repos is listed as read but not marked so: write.
		if len(tools) != 3 || got["get_issue"] != true || got["create_issue"] || got["list_repos"] || tools[2].Schema["type"] != "object" {
			t.Fatalf("sse=%v list: %+v", sse, tools)
		}
		res, err := cs.callTool(ctx, "k1", c, "get_issue", Map{"n": 7})
		if err != nil || res.Text != "issue 7: crash on start" || res.Skipped != 1 || res.IsError {
			t.Fatalf("sse=%v call: %v %+v", sse, err, res)
		}
	}
	// The cache answers without a new session.
	before := f.mcp.sessions
	if _, err := cs.listTools(ctx, "k1", cs.catalog["github"]); err != nil || f.mcp.sessions != before {
		t.Fatalf("cache: %v %d %d", err, before, f.mcp.sessions)
	}
	if f.mcp.deletes == 0 {
		t.Fatal("sessions were not closed")
	}
	// Results are capped.
	f.mcp.result = strings.Repeat("x", 3000)
	cs.catalog["github"].MaxResult = 1024
	res, err := cs.callTool(ctx, "k1", cs.catalog["github"], "get_issue", Map{})
	if err != nil || len(res.Text) != 1024 || !res.Truncated {
		t.Fatalf("cap: %v %d %v", err, len(res.Text), res.Truncated)
	}
	// SECURITY: an unknown protocol version fails closed.
	f.mcp.version = "1999-01-01"
	if _, err := cs.callTool(ctx, "k1", cs.catalog["github"], "get_issue", Map{}); err != errConnectorProtocol {
		t.Fatalf("protocol: %v", err)
	}
	f.mcp.version = "2025-11-25"
	// No sign-in, an expired one, or a token the service refuses.
	if _, err := cs.callTool(ctx, "k2", cs.catalog["github"], "get_issue", Map{}); err != errConnectorNotConnected {
		t.Fatalf("not connected: %v", err)
	}
	cs.store.put("k3", "github", &connectorTokens{AccessToken: "AT-wrong", ExpiresAt: time.Now().Add(time.Hour)})
	if _, err := cs.callTool(ctx, "k3", cs.catalog["github"], "get_issue", Map{}); err != errConnectorAuth {
		t.Fatalf("refused token: %v", err)
	}
	// SECURITY: the token went only in the Authorization header.
	for _, a := range f.mcp.auths {
		if a != "Bearer AT-1" {
			t.Fatalf("unexpected authorization %q", a)
		}
	}
}

func TestSSEFind(t *testing.T) {
	stream := "data: {\"jsonrpc\":\"2.0\",\"method\":\"x\"}\n\n: comment\ndata: {\"jsonrpc\":\"2.0\",\n" +
		"data: \"id\":3,\"result\":{}}\n\n"
	b, err := sseFind(strings.NewReader(stream), 3, 1<<10)
	if err != nil || !strings.Contains(string(b), `"id":3`) {
		t.Fatalf("multi-line event: %v %s", err, b)
	}
	if _, err := sseFind(strings.NewReader(stream), 4, 1<<10); err != errConnectorProtocol {
		t.Fatalf("missing id: %v", err)
	}
	if _, err := sseFind(strings.NewReader("data: "+strings.Repeat("y", 5000)+"\n\n"), 1, 1024); err != errConnectorTooLarge {
		t.Fatalf("too large: %v", err)
	}
}

func TestConnectorSettingsRoute(t *testing.T) {
	f := newFakeOAuth(t)
	e := setup(t, nil)
	e.gw.conns, e.gw.Cfg.Connectors = f.service(t), "all"
	_, user, _ := e.gw.Keys.Create("u", "user", nil, nil)
	_, other, _ := e.gw.Keys.Create("o", "user", nil, nil)
	r := e.call("GET", "/v1/connectors/settings", user, nil)
	if r.status != 200 || r.json["connector_trust"] != "trusted" || r.json["connector_approvals"] != "reads_once" {
		t.Fatalf("defaults: %d %s", r.status, r.text)
	}
	for _, b := range []Map{{"connector_trust": "public", "connector_approvals": "reads_once"}, {"connector_trust": "own"},
		{"connector_trust": "own", "connector_approvals": "never"}, {"connector_trust": "own", "connector_approvals": "every_call", "x": 1}} {
		if r := e.call("PUT", "/v1/connectors/settings", user, b); r.status != 400 {
			t.Fatalf("bad settings %v: %d", b, r.status)
		}
	}
	if r := e.call("PUT", "/v1/connectors/settings", user, Map{"connector_trust": "own", "connector_approvals": "every_call"}); r.status != 200 {
		t.Fatalf("put: %d %s", r.status, r.text)
	}
	if r := e.call("GET", "/v1/connectors/settings", user, nil); r.json["connector_trust"] != "own" || r.json["connector_approvals"] != "every_call" {
		t.Fatalf("after put: %s", r.text)
	}
	// SECURITY: settings are per key (CWE-639).
	if r := e.call("GET", "/v1/connectors/settings", other, nil); r.json["connector_trust"] != "trusted" {
		t.Fatalf("other key: %s", r.text)
	}
	for _, id := range []string{"settings", "oauth"} {
		doc := `{"connectors":[{"id":"` + id + `","name":"S","mcp_url":"https://mcp.example.com/","client_id":"x"}]}`
		if _, err := loadConnectorCatalog(writeTemp(t, "c.json", []byte(doc)), false); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Fatalf("reserved id %s: %v", id, err)
		}
	}
}

// TestGitHubCatalogExample loads the shipped GitHub example (CN3) the way the gateway does: it must pass every catalog
// check with a client secret file in place, stay read-only, use the server's read-only address and list read tools only.
func TestGitHubCatalogExample(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "deploy", "connectors", "github.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	secret := writeTemp(t, "secret", []byte("s3cret\n"))
	doc := strings.Replace(string(b), "/run/secrets/github-oauth-client-secret", filepath.ToSlash(secret), 1) // JSON-safe on Windows
	cat, err := loadConnectorCatalog(writeTemp(t, "github.json", []byte(doc)), false)
	if err != nil {
		t.Fatalf("example: %v", err)
	}
	c := cat["github"]
	if c == nil || !c.ReadOnly || !strings.HasSuffix(c.MCPURL, "/mcp/readonly") || len(c.Tools) != len(c.ReadTools) || c.clientSecret != "s3cret" {
		t.Fatalf("github entry: %+v", c)
	}
	for _, tool := range c.Tools {
		if connectorModelName("github", tool) == "" {
			t.Fatalf("tool %s has no model name", tool)
		}
	}
}

// connectorRunEnv is an agent-run gateway with the fake connector and a signed-in project owner.
func connectorRunEnv(t *testing.T) (*attachEnv, *fakeOAuth, *fakeNode, string, string) {
	ae := agentEnv(t, func(c *Config) { c.AutoImprove = true }) // missions on: their auto-approve is checked too
	f := newFakeOAuth(t)
	ae.gw.conns, ae.gw.Cfg.Connectors = f.service(t), "all"
	fn, _ := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	signedIn(t, ae.gw.conns, ae.gw.Keys.Authenticate(owner).ID)
	return ae, f, fn, owner, pid
}

func TestConnectorRunRequest(t *testing.T) {
	ae, f, _, owner, pid := connectorRunEnv(t)
	other, _ := projectKey(t, ae.env)
	for _, c := range []struct {
		body   Map
		status int
		code   string
	}{
		{Map{"connector_trust": "own"}, 400, "invalid_request"},
		{Map{"connectors": []string{}}, 400, "invalid_request"},
		{Map{"connectors": []string{"nope"}}, 400, "unknown_connector"},
		{Map{"connectors": []string{"github", "github"}}, 400, "invalid_request"},
		{Map{"connectors": []string{"github"}, "connector_trust": "public"}, 400, "invalid_request"},
		{Map{"connectors": []string{"github"}, "connector_approvals": "never"}, 400, "invalid_request"},
		{Map{"connectors": []string{"github"}, "max_connector_calls": 0}, 400, "invalid_request"},
	} {
		b := runBody(pid)
		for k, v := range c.body {
			b[k] = v
		}
		if r := ae.call("POST", "/v1/agents/runs", owner, b); r.status != c.status || errCode(r) != c.code {
			t.Fatalf("%v: %d %s", c.body, r.status, r.text)
		}
	}
	// SECURITY: the service is not asked for a request that is refused anyway (CWE-400).
	f.mcp.mu.Lock()
	asked := len(f.mcp.auths)
	f.mcp.mu.Unlock()
	eq(t, asked, 0, "requests that reached the service")
	// A key that is not signed in.
	pid2 := newProject(t, ae.env, other, "P2")
	b := runBody(pid2)
	b["connectors"] = []string{"github"}
	if r := ae.call("POST", "/v1/agents/runs", other, b); r.status != 409 || errCode(r) != "connector_not_connected" {
		t.Fatalf("not signed in: %d %s", r.status, r.text)
	}
	// Connectors off for the key.
	ae.gw.Cfg.Connectors = "admin"
	b = runBody(pid)
	b["connectors"] = []string{"github"}
	if r := ae.call("POST", "/v1/agents/runs", owner, b); r.status != 403 || errCode(r) != "connectors_not_allowed" {
		t.Fatalf("off: %d %s", r.status, r.text)
	}
}

func TestConnectorRunApprovalsAndTrust(t *testing.T) {
	ae, f, fn, owner, pid := connectorRunEnv(t)
	read := toolCallOf("github__get_issue", Map{"n": 7})
	write := toolCallOf("github__create_issue", Map{"title": "x"})
	m := newScript(fn, callTools(read), callTools(read), callTools(write), func(b Map) []Map {
		c := toolMessage(t, b)
		if toolErrCode(c) != "approval_rejected" {
			t.Errorf("write after reject: %v", c)
		}
		return answer("done")
	})
	b := runBody(pid, "read_file")
	b["connectors"] = []string{"github"}
	id := startRun(t, ae, owner, b)
	// First read waits; access "connector", never "read" or "write" (the chat's Auto approves "write").
	a := pendingOf(t, ae, owner, id)
	if a["tool"] != "github__get_issue" || a["access"] != "connector" || a["connector"] != "github" || a["remote_tool"] != "get_issue" ||
		a["connector_access"] != "read" || a["connector_name"] != "GitHub" {
		t.Fatalf("first read approval: %v", a)
	}
	// SECURITY: auto-approve (missions) refuses connector calls.
	if _, _, held, okd := ae.gw.missions.autoApprove(id); okd || held == "" {
		t.Fatalf("auto-approved a connector call: %q", held)
	}
	mustStatus(t, decide(ae, owner, id, Map{"approval_id": a["id"], "decision": "approve", "arguments_sha256": a["arguments_sha256"]}), 200, "approve")
	// The second read of the same connector runs without asking (reads_once); the write asks.
	a = pendingOf(t, ae, owner, id)
	if a["tool"] != "github__create_issue" || a["connector_access"] != "write" {
		t.Fatalf("write approval: %v", a)
	}
	mustStatus(t, decide(ae, owner, id, Map{"approval_id": a["id"], "decision": "reject"}), 200, "reject")
	run := waitRun(t, ae, owner, id)
	if run["state"] != agentCompleted || run["connector_calls"] != float64(2) || run["connector_data"] != true || run["web_content"] != true {
		t.Fatalf("run: %v", run)
	}
	if len(f.mcp.calls) != 2 {
		t.Fatalf("service calls: %d", len(f.mcp.calls))
	}
	// The model saw the result fenced as data from the service, with the note about connector tools.
	c := toolMessage(t, m.body(1))
	if c["source"] != "connector" || c["untrusted"] != true || c["result"] != "issue 7: crash on start" || c["non_text_parts_left_out"] != float64(1) {
		t.Fatalf("tool message: %v", c)
	}
	note := m.body(0)["messages"].([]any)[0].(map[string]any)["content"].(string)
	if !strings.Contains(note, agentConnectorNote) {
		t.Fatalf("system note: %q", note)
	}
	// The tool list was offered under model names with labelled descriptions.
	defs, _ := json.Marshal(m.body(0)["tools"])
	if !strings.Contains(string(defs), "github__get_issue") || !strings.Contains(string(defs), "[GitHub connector, read tool") {
		t.Fatalf("defs: %s", defs)
	}
	// SECURITY: no token in what the model or a node saw, nor in the run's API answers.
	for i := 0; i < m.count(); i++ {
		if bb, _ := json.Marshal(m.body(i)); strings.Contains(string(bb), "AT-1") {
			t.Fatal("token reached the model host")
		}
	}
	tools := mustStatus(t, ae.call("GET", "/v1/agents/runs/"+id+"/tools", owner, nil), 200, "tools")
	if strings.Contains(tools.text, "AT-1") || !strings.Contains(tools.text, `"access":"connector"`) || !strings.Contains(tools.text, `"approval":"first_read"`) {
		t.Fatalf("tools view: %s", tools.text)
	}
	// SECURITY: the trust floor: once the run holds connector data, its calls need trusted nodes (default).
	if fl, holds := ae.gw.agents.connectorFloor(id); !holds || fl != TrustTrusted {
		t.Fatalf("floor: %v %v", fl, holds)
	}
}

func TestConnectorRunEveryCallAndLimit(t *testing.T) {
	ae, f, fn, owner, pid := connectorRunEnv(t)
	read := toolCallOf("github__get_issue", Map{"n": 1})
	m := newScript(fn, callTools(read), callTools(read), func(b Map) []Map {
		if c := toolMessage(t, b); toolErrCode(c) != "connector_call_limit" {
			t.Errorf("second call: %v", c)
		}
		return answer("ok")
	})
	b := runBody(pid)
	b["connectors"] = []string{"github"}
	b["connector_approvals"], b["connector_trust"], b["max_connector_calls"] = "every_call", "any", 1
	id := startRun(t, ae, owner, b)
	a := pendingOf(t, ae, owner, id)
	mustStatus(t, decide(ae, owner, id, Map{"approval_id": a["id"], "decision": "approve", "arguments_sha256": a["arguments_sha256"]}), 200, "approve")
	run := waitRun(t, ae, owner, id)
	if run["state"] != agentCompleted || len(f.mcp.calls) != 1 || run["connector_trust"] != "any" || m.count() != 3 {
		t.Fatalf("run: %v calls=%d steps=%d", run, len(f.mcp.calls), m.count())
	}
	// "any" raises nothing: the key's own level still applies.
	if fl, holds := ae.gw.agents.connectorFloor(id); !holds || fl != TrustPublic {
		t.Fatalf("any floor: %v", fl)
	}

	// every_call: a second read of the same connector asks again.
	m = newScript(fn, callTools(read), callTools(read))
	b["connector_trust"], b["max_connector_calls"] = "trusted", 4
	id = startRun(t, ae, owner, b)
	for i := 0; i < 2; i++ {
		a = pendingOf(t, ae, owner, id)
		mustStatus(t, decide(ae, owner, id, Map{"approval_id": a["id"], "decision": "approve", "arguments_sha256": a["arguments_sha256"]}), 200, "approve")
	}
	if run = waitRun(t, ae, owner, id); run["state"] != agentCompleted || run["connector_calls"] != float64(2) {
		t.Fatalf("every_call run: %v", run)
	}

	// SECURITY: "own" keeps the data on private nodes: this gateway's only node is trusted, so the step after the
	// connector result finds no node and the run fails instead of sending the data further (ADR-058 C2, NIST AC-4).
	newScript(fn, callTools(read), func(Map) []Map { t.Error("model called on a trusted node with own data"); return answer("x") })
	b["connector_trust"], b["connector_approvals"] = "own", "reads_once"
	id = startRun(t, ae, owner, b)
	a = pendingOf(t, ae, owner, id)
	mustStatus(t, decide(ae, owner, id, Map{"approval_id": a["id"], "decision": "approve", "arguments_sha256": a["arguments_sha256"]}), 200, "approve")
	run = waitRun(t, ae, owner, id)
	if e, _ := run["error"].(map[string]any); run["state"] != agentFailed || e["code"] != "no_eligible_node" {
		t.Fatalf("own run: %v", run)
	}
	if fl, _ := ae.gw.agents.connectorFloor(id); fl != TrustPrivate {
		t.Fatalf("own floor: %v", fl)
	}
}

// TestConnectorServiceDown: a service that does not answer gives the caller a fixed text; only the operator's log says
// why, in one line and without the token or the message.
func TestConnectorServiceDown(t *testing.T) {
	ae, f, _, owner, pid := connectorRunEnv(t)
	f.srv.Close()
	var logs syncBuf
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	b := runBody(pid)
	b["connectors"] = []string{"github"}
	r := ae.call("POST", "/v1/agents/runs", owner, b)
	if r.status != 502 || errCode(r) != "connector_unavailable" || strings.Contains(r.text, "127.0.0.1") {
		t.Fatalf("service down: %d %s", r.status, r.text)
	}
	got := logs.String()
	if !strings.Contains(got, `connectors: github could not be reached: "dial tcp 127.0.0.1:`) || strings.Contains(got, "AT-1") || strings.Contains(got, "initialize") {
		t.Fatalf("operator's log: %s", got)
	}
}
