package gateway

// context_pool_test.go -- tests of the context pool on the gateway (context_pool.go,
// context_pool_tools.go): roles, off-by-default, builds, search, outline, chunk, staleness,
// hostile arguments, the toolkit gate, runs and MCP sessions, and deletion with the project.
//
// SECURITY: these tests pin the rules of ADR-020: viewers read and editors build (NIST AC-3),
// a switched-off pool is invisible and refuses (CM-7), derived data never serves a changed or
// deleted file as current (SI-12), arguments are validated (CWE-20, CWE-22) and the pool folder
// goes with the project (SI-12).

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var poolFiles = map[string]string{
	"cmd/main.go":   "package main\n\nfunc main() {\n\tstartServer()\n}\n",
	"pkg/auth.go":   "package pkg\n\n// Authenticate checks the bearer token of a request.\nfunc Authenticate(token string) bool {\n\treturn validateBearerToken(token)\n}\n",
	"pkg/store.go":  "package pkg\n\ntype Store struct{}\n\nfunc (s *Store) SaveRecord() error { return nil }\n",
	"docs/guide.md": "# Guide\n\nHow to configure the server and rotate the signing key.\n",
	"img/logo.png":  "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01",
}

// poolOn switches the pool on and lifts the key rate limit, which the many writes of a test
// would otherwise hit.
func poolOn(c *Config) { c.ContextPool, c.KeyRateRPS, c.KeyRateBurst = true, 1000, 1000 }

// poolProject creates a project of the given files with an owner, a viewer and an outsider.
func poolProject(t *testing.T, e *env, files map[string]string) (owner, viewer, outsider, pid string) {
	t.Helper()
	owner, _ = projectKey(t, e)
	viewer, viewerID := projectKey(t, e)
	outsider, _ = projectKey(t, e)
	pid = newProject(t, e, owner, "Pool")
	mustStatus(t, e.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{viewerID: "viewer"}}), 200, "member")
	var changes []Map
	for p, c := range files {
		changes = append(changes, Map{"path": p, "file_id": simpleUpload(t, e, owner, filepath.Base(p), []byte(c))})
	}
	mustStatus(t, commitTo(e, owner, pid, 0, changes...), 200, "commit")
	return
}

func ctxPath(pid, sub string) string { return "/v1/projects/" + pid + "/context" + sub }

// buildPool starts a build as key and waits for it to finish.
func buildPool(t *testing.T, e *env, key, pid string) Map {
	t.Helper()
	return buildPoolWith(t, e, key, pid, nil)
}

// buildPoolWith starts a build with a request body and waits for it.
func buildPoolWith(t *testing.T, e *env, key, pid string, body Map) Map {
	t.Helper()
	var b any
	if body != nil {
		b = body
	}
	mustStatus(t, e.call("POST", ctxPath(pid, "/build"), key, b), 202, "build")
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		r := mustStatus(t, e.call("GET", ctxPath(pid, ""), key, nil), 200, "state")
		if b, _ := r.json["build"].(map[string]any); b != nil && b["state"] != poolBuildRunning {
			if b["state"] != poolBuildCompleted {
				t.Fatalf("build: %v", b)
			}
			return r.json
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("build did not finish")
	return nil
}

func TestContextPoolOffByDefault(t *testing.T) {
	e := setup(t, nil)
	owner, _, _, pid := poolProject(t, e, map[string]string{"a.txt": "alpha"})
	// SECURITY: a gateway without GATEWAY_CONTEXT_POOL has no pool routes, tools or folder.
	for _, c := range [][2]string{{"GET", ""}, {"POST", "/build"}, {"POST", "/search"}, {"DELETE", ""}} {
		if r := e.call(c[0], ctxPath(pid, c[1]), owner, Map{"query": "alpha"}); r.status != 503 || errCode(r) != "service_unavailable" {
			t.Errorf("%s %s: %d %s", c[0], c[1], r.status, r.text)
		}
	}
	r := mustStatus(t, e.call("GET", "/v1/toolkits", owner, nil), 200, "toolkits")
	for _, x := range r.json["data"].([]any) {
		if x.(map[string]any)["name"] == "context-pool" {
			t.Fatal("context-pool is listed although the pool is off")
		}
	}
	if _, err := os.Stat(filepath.Join(e.gw.Cfg.WorkspaceDir, poolDirName)); !os.IsNotExist(err) {
		t.Fatal("the pool folder exists although the pool is off")
	}
}

func TestContextPoolBuildAndSearch(t *testing.T) {
	e := setup(t, poolOn)
	owner, viewer, outsider, pid := poolProject(t, e, poolFiles)

	// Before a build: state without an index, search says so.
	r := mustStatus(t, e.call("GET", ctxPath(pid, ""), viewer, nil), 200, "state")
	if r.json["index"] != nil || r.json["build"] != nil || r.json["retrieval"] != "lexical" || r.json["enabled"] != true {
		t.Fatalf("state: %s", r.text)
	}
	r = e.call("POST", ctxPath(pid, "/search"), viewer, Map{"query": "bearer token"})
	if r.status != 409 || errCode(r) != "index_missing" {
		t.Fatalf("search without index: %d %s", r.status, r.text)
	}
	// SECURITY: roles. A viewer reads but does not build or cancel or delete; an outsider sees
	// nothing, with the same 404 as for any project (CWE-639).
	for _, c := range [][2]string{{"POST", "/build"}, {"DELETE", "/build"}, {"DELETE", ""}} {
		if r := e.call(c[0], ctxPath(pid, c[1]), viewer, nil); r.status != 403 {
			t.Errorf("viewer %s %s: %d %s", c[0], c[1], r.status, r.text)
		}
	}
	for _, c := range [][2]string{{"GET", ""}, {"POST", "/build"}, {"POST", "/search"}, {"DELETE", ""}, {"DELETE", "/build"}} {
		if r := e.call(c[0], ctxPath(pid, c[1]), outsider, Map{"query": "x"}); r.status != 404 {
			t.Errorf("outsider %s %s: %d", c[0], c[1], r.status)
		}
	}
	eq(t, e.call("POST", ctxPath(pid, "/build"), "", nil).status, 401, "no key")
	r = e.call("DELETE", ctxPath(pid, "/build"), owner, nil)
	if r.status != 409 || errCode(r) != "no_build" {
		t.Fatalf("cancel without build: %d %s", r.status, r.text)
	}
	eq(t, e.call("POST", ctxPath(pid, "/build"), owner, Map{"force": true}).status, 400, "unknown field")
	eq(t, e.call("GET", ctxPath(pid, "/nope"), owner, nil).status, 404, "unknown sub route")
	eq(t, e.call("PUT", ctxPath(pid, "/build"), owner, nil).status, 405, "method")

	state := buildPool(t, e, owner, pid)
	idx := state["index"].(map[string]any)
	if idx["files"] != float64(5) || idx["indexed"] != float64(4) || idx["skipped"] != float64(1) || idx["stale"] != false ||
		idx["skipped_reasons"].(map[string]any)["not_text"] != float64(1) {
		t.Fatalf("index: %v", idx)
	}
	// A second build while idle is allowed and reuses entries (digests unchanged).
	buildPool(t, e, owner, pid)

	// Search as a viewer: the right file first, with line range and snippet.
	r = mustStatus(t, e.call("POST", ctxPath(pid, "/search"), viewer, Map{"query": "where is the bearer token validated"}), 200, "search")
	hits := r.json["hits"].([]any)
	if r.json["object"] != "context.search" || r.json["retrieval"] != "lexical" || r.json["stale"] != false || r.json["untrusted"] != true || len(hits) == 0 {
		t.Fatalf("search: %s", r.text)
	}
	h := hits[0].(map[string]any)
	if h["path"] != "pkg/auth.go" || h["start_line"] != float64(1) || h["end_line"] != float64(6) ||
		!strings.Contains(h["snippet"].(string), "validateBearerToken") || !strings.HasSuffix(h["chunk_id"].(string), ":0") {
		t.Fatalf("hit: %v", h)
	}
	// Identifier parts, path prefix and max_results.
	r = mustStatus(t, e.call("POST", ctxPath(pid, "/search"), viewer, Map{"query": "save record", "path_prefix": "pkg"}), 200, "prefix")
	if hs := r.json["hits"].([]any); len(hs) != 1 || hs[0].(map[string]any)["path"] != "pkg/store.go" {
		t.Fatalf("prefix hits: %s", r.text)
	}
	r = mustStatus(t, e.call("POST", ctxPath(pid, "/search"), viewer, Map{"query": "server", "path_prefix": "cmd/main.go", "max_results": 1}), 200, "file prefix")
	if hs := r.json["hits"].([]any); len(hs) != 1 || hs[0].(map[string]any)["path"] != "cmd/main.go" {
		t.Fatalf("file prefix hits: %s", r.text)
	}
	// SECURITY: hostile arguments are refused before any work (CWE-20, CWE-22).
	for name, body := range map[string]Map{
		"empty query": {"query": "  "}, "no query": {}, "number query": {"query": 5}, "long query": {"query": strings.Repeat("a", 513)},
		"bad max": {"query": "x", "max_results": 0}, "big max": {"query": "x", "max_results": 21}, "frac max": {"query": "x", "max_results": 1.5},
		"traversal": {"query": "x", "path_prefix": "../etc"}, "absolute": {"query": "x", "path_prefix": "/etc"}, "backslash": {"query": "x", "path_prefix": "a\\b"},
		"reserved": {"query": "x", "path_prefix": ".p2p-tmp-1"}, "unknown": {"query": "x", "mode": "dense"},
	} {
		if r := e.call("POST", ctxPath(pid, "/search"), viewer, body); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.text)
		}
	}

	// The project changes: the answer says stale, a changed file's hit has no text, a deleted
	// file's hit is gone (derived data does not outlive its source).
	newAuth := simpleUpload(t, e, owner, "auth.go", []byte("package pkg\n\nfunc Authenticate() {}\n"))
	mustStatus(t, commitTo(e, owner, pid, 1, Map{"path": "pkg/auth.go", "file_id": newAuth}, Map{"path": "docs/guide.md", "delete": true}), 200, "edit")
	r = mustStatus(t, e.call("POST", ctxPath(pid, "/search"), viewer, Map{"query": "bearer token signing key"}), 200, "stale search")
	if r.json["stale"] != true || r.json["index_version"] != float64(1) || r.json["project_version"] != float64(2) {
		t.Fatalf("stale: %s", r.text)
	}
	var sawChanged bool
	for _, x := range r.json["hits"].([]any) {
		h := x.(map[string]any)
		if h["path"] == "docs/guide.md" {
			t.Fatalf("a deleted file is still a hit: %v", h)
		}
		if h["path"] == "pkg/auth.go" {
			sawChanged = true
			if h["changed"] != true || h["snippet"] != nil {
				t.Fatalf("changed hit: %v", h)
			}
		}
	}
	if !sawChanged {
		t.Fatalf("the changed file is not in the hits: %s", r.text)
	}
	if st := mustStatus(t, e.call("GET", ctxPath(pid, ""), viewer, nil), 200, "state").json["index"].(map[string]any); st["stale"] != true {
		t.Fatalf("state stale: %v", st)
	}
	// A new build brings it current, and the old derived data is gone from disk.
	oldAuth := sha256HexBytes([]byte(poolFiles["pkg/auth.go"]))
	buildPool(t, e, owner, pid)
	if _, err := os.Stat(filepath.Join(e.gw.Cfg.WorkspaceDir, poolDirName, pid, "files", oldAuth+".json")); !os.IsNotExist(err) {
		t.Fatal("the entry of the old version of a changed file remains")
	}
	r = mustStatus(t, e.call("POST", ctxPath(pid, "/search"), viewer, Map{"query": "authenticate"}), 200, "fresh search")
	if r.json["stale"] != false || r.json["hits"].([]any)[0].(map[string]any)["changed"] != nil {
		t.Fatalf("fresh: %s", r.text)
	}
}

func TestContextPoolBuildLimits(t *testing.T) {
	e := setup(t, poolOn)
	owner, _, _, pid := poolProject(t, e, map[string]string{"a.txt": "alpha"})
	p := e.gw.pool
	// SECURITY: one build per project and a cap on builds at once (CWE-400).
	p.mu.Lock()
	p.builds[pid] = &poolBuild{State: poolBuildRunning, cancel: func() {}, done: make(chan struct{})}
	p.mu.Unlock()
	r := e.call("POST", ctxPath(pid, "/build"), owner, nil)
	if r.status != 409 || errCode(r) != "build_running" {
		t.Fatalf("second build: %d %s", r.status, r.text)
	}
	// Cancelling a running build is accepted.
	cancelled := false
	p.mu.Lock()
	p.builds[pid].cancel = func() { cancelled = true }
	p.mu.Unlock()
	mustStatus(t, e.call("DELETE", ctxPath(pid, "/build"), owner, nil), 200, "cancel")
	if !cancelled {
		t.Fatal("cancel did not reach the build")
	}
	p.mu.Lock()
	delete(p.builds, pid)
	p.running = poolMaxBuilds
	p.mu.Unlock()
	r = e.call("POST", ctxPath(pid, "/build"), owner, nil)
	if r.status != 429 || errCode(r) != "busy" {
		t.Fatalf("build cap: %d %s", r.status, r.text)
	}
}

func TestContextPoolToolRoute(t *testing.T) {
	ae := toolsEnv(t, poolOn)
	owner, viewer, outsider, pid := poolProject(t, ae.env, poolFiles)
	call := func(key, tool string, args Map) resp {
		return ae.call("POST", toolPath(pid, tool), key, Map{"arguments": args})
	}
	structured := func(r resp) map[string]any {
		t.Helper()
		mustStatus(t, r, 200, "tool")
		if r.json["untrusted"] != true || r.json["toolkit"] != "context-pool" || r.json["object"] != "workspace.tool_result" {
			t.Fatalf("result: %s", r.text)
		}
		return r.json["structured"].(map[string]any)
	}
	errOf := func(r resp) string {
		t.Helper()
		mustStatus(t, r, 200, "tool")
		if r.json["is_error"] != true {
			t.Fatalf("expected a tool error: %s", r.text)
		}
		return r.json["structured"].(map[string]any)["error"].(map[string]any)["code"].(string)
	}

	// No index yet: a tool error the model can act on.
	eq(t, errOf(call(viewer, "context_search", Map{"query": "token"})), "index_missing", "search before build")
	eq(t, errOf(call(viewer, "context_outline", Map{})), "index_missing", "outline before build")
	buildPool(t, ae.env, owner, pid)

	// context_outline: project, folder, file, unknown, hostile.
	o := structured(call(viewer, "context_outline", Map{}))
	if o["kind"] != "project" || o["files"] != float64(5) || o["chunks"] != float64(4) || o["stale"] != false {
		t.Fatalf("project outline: %v", o)
	}
	names := map[string]string{}
	for _, x := range o["entries"].([]any) {
		m := x.(map[string]any)
		names[m["name"].(string)] = m["kind"].(string)
	}
	if names["cmd"] != "dir" || names["pkg"] != "dir" || names["docs"] != "dir" || names["img"] != "dir" || len(names) != 4 {
		t.Fatalf("entries: %v", names)
	}
	o = structured(call(viewer, "context_outline", Map{"path": "pkg"}))
	if o["kind"] != "folder" || o["total_entries"] != float64(2) {
		t.Fatalf("folder outline: %v", o)
	}
	o = structured(call(viewer, "context_outline", Map{"path": "pkg/auth.go"}))
	defs := o["definitions"].([]any)
	if o["kind"] != "file" || o["lines"] != float64(6) || len(defs) != 1 || defs[0].(map[string]any)["name"] != "Authenticate" ||
		defs[0].(map[string]any)["line"] != float64(4) {
		t.Fatalf("file outline: %v", o)
	}
	o = structured(call(viewer, "context_outline", Map{"path": "img/logo.png"}))
	if o["state"] != "skipped" || o["reason"] != "not_text" || o["definitions"] != nil {
		t.Fatalf("skipped file outline: %v", o)
	}
	o = structured(call(viewer, "context_outline", Map{"max_entries": 2}))
	if o["truncated"] != true || len(o["entries"].([]any)) != 2 {
		t.Fatalf("truncation: %v", o)
	}
	eq(t, errOf(call(viewer, "context_outline", Map{"path": "nope/x.go"})), "not_found", "unknown path")
	eq(t, errOf(call(viewer, "context_outline", Map{"max_entries": 0})), "invalid_argument", "bad max")
	eq(t, call(viewer, "context_outline", Map{"path": "../x"}).status, 400, "traversal path")

	// context_search -> context_chunk round trip, exact text.
	s := structured(call(viewer, "context_search", Map{"query": "bearer token", "max_results": 3}))
	hit := s["hits"].([]any)[0].(map[string]any)
	if hit["path"] != "pkg/auth.go" {
		t.Fatalf("search: %v", s)
	}
	c := structured(call(viewer, "context_chunk", Map{"chunk_id": hit["chunk_id"]}))
	if c["path"] != "pkg/auth.go" || c["text"] != strings.TrimRight(poolFiles["pkg/auth.go"], "\n") || c["start_line"] != float64(1) || c["end_line"] != float64(6) {
		t.Fatalf("chunk: %v", c)
	}
	// SECURITY: malformed, foreign and out-of-range chunk ids are tool errors (CWE-20, CWE-639).
	sha := sha256HexBytes([]byte(poolFiles["pkg/auth.go"]))
	for id, code := range map[string]string{"": "invalid_argument", "x": "invalid_argument", sha: "invalid_argument", sha + ":x": "invalid_argument",
		sha + ":-1": "invalid_argument", sha + ":99999": "invalid_argument", "../../etc/passwd:0": "invalid_argument",
		strings.ToUpper(sha) + ":0": "invalid_argument", sha + ":7": "not_found", sha256HexBytes([]byte("other")) + ":0": "not_found"} {
		if got := errOf(call(viewer, "context_chunk", Map{"chunk_id": id})); got != code {
			t.Errorf("chunk id %q: %s want %s", id, got, code)
		}
	}
	eq(t, errOf(call(viewer, "context_chunk", Map{"chunk_id": hit["chunk_id"], "path": "pkg/store.go"})), "not_found", "chunk with the wrong path")
	// A changed file: the chunk is not served any more.
	newAuth := simpleUpload(t, ae.env, owner, "auth.go", []byte("package pkg\n"))
	mustStatus(t, commitTo(ae.env, owner, pid, 1, Map{"path": "pkg/auth.go", "file_id": newAuth}), 200, "edit")
	eq(t, errOf(call(viewer, "context_chunk", Map{"chunk_id": hit["chunk_id"]})), "changed", "chunk of a changed file")
	o = structured(call(viewer, "context_outline", Map{"path": "pkg/auth.go"}))
	if o["changed"] != true || o["stale"] != true {
		t.Fatalf("outline of a changed file: %v", o)
	}

	// SECURITY: an outsider gets the project 404; the registry and the project tool list show the toolkit.
	eq(t, call(outsider, "context_search", Map{"query": "x"}).status, 404, "outsider")
	tk := toolkitEntry(t, mustStatus(t, ae.call("GET", "/v1/toolkits", viewer, nil), 200, "toolkits"), "context-pool")
	if tk["kind"] != toolKindGateway || tk["version"] != contextPoolToolkitVersion || len(tk["tools"].([]any)) != 8 {
		t.Fatalf("toolkit entry: %v", tk)
	}
	for _, x := range tk["tools"].([]any) {
		if m := x.(map[string]any); m["access"] != "read" || m["approval"] != "auto" || m["agent_runs"] != true {
			t.Fatalf("tool entry: %v", m)
		}
	}
	list := mustStatus(t, ae.call("GET", "/v1/projects/"+pid+"/workspace/tools", viewer, nil), 200, "tool list")
	found := false
	for _, x := range list.json["data"].([]any) {
		if m := x.(map[string]any); m["name"] == "context_search" {
			found = true
			if m["available"] != true || m["kind"] != toolKindGateway || m["allowed"] != true {
				t.Fatalf("listed: %v", m)
			}
		}
	}
	if !found {
		t.Fatal("context_search is not in the project's tool list")
	}
}

func TestContextPoolToolsOffAreRefused(t *testing.T) {
	ae := toolsEnv(t, nil) // the pool is off
	owner, viewer, pid := func() (string, string, string) {
		o, v, _, p := poolProject(t, ae.env, map[string]string{"a.txt": "alpha"})
		return o, v, p
	}()
	_ = owner
	// SECURITY: a switched-off toolkit cannot be run even though its tools are in the table.
	r := ae.call("POST", toolPath(pid, "context_search"), viewer, Map{"arguments": Map{"query": "alpha"}})
	if r.status != 503 || errCode(r) != "service_unavailable" {
		t.Fatalf("tool route: %d %s", r.status, r.text)
	}
	list := mustStatus(t, ae.call("GET", "/v1/projects/"+pid+"/workspace/tools", viewer, nil), 200, "tool list")
	for _, x := range list.json["data"].([]any) {
		if strings.HasPrefix(x.(map[string]any)["name"].(string), "context_") {
			t.Fatalf("a context tool is listed: %v", x)
		}
	}
}

func TestContextPoolRunsAndMCP(t *testing.T) {
	ae := agentEnv(t, func(c *Config) { poolOn(c); c.MCPEndpoint = true })
	f, tn := newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	mustStatus(t, commitTo(ae.env, owner, pid, 1,
		Map{"path": "pkg/auth.go", "file_id": simpleUpload(t, ae.env, owner, "auth.go", []byte(poolFiles["pkg/auth.go"]))}), 200, "commit")
	buildPool(t, ae.env, owner, pid)

	// An agent run: the model calls context_search; the answer comes back as untrusted data
	// and no node is involved.
	m := newScript(f, callTools(toolCallOf("context_search", Map{"query": "bearer token", "max_results": 50})))
	id := startRun(t, ae, viewer, runBody(pid, "context_search", "context_outline", "context_chunk"))
	run := waitRun(t, ae, viewer, id)
	if run["state"] != agentCompleted || run["tool_calls"] != float64(1) {
		t.Fatalf("run: %v", run)
	}
	msgs := m.body(1)["messages"].([]any)
	last := msgs[len(msgs)-1].(map[string]any)
	content, _ := last["content"].(string)
	if last["role"] != "tool" || !strings.Contains(content, `"untrusted":true`) || !strings.Contains(content, "pkg/auth.go") || !strings.Contains(content, "validateBearerToken") {
		t.Fatalf("tool message: %v", last)
	}
	eq(t, tn.count(), 0, "node calls")
	// The run capped max_results at 8 (agentReadCaps) even though the model asked for 50.
	if agentReadCaps["context_search"]["max_results"] != 8 {
		t.Fatal("the run cap of context_search changed")
	}

	// MCP: a read session lists and calls the tools.
	cl := newMCP(t, ae, viewer, pid, "")
	cl.initialize("2025-06-18")
	listed := "," + strings.Join(toolNames(t, cl.request("tools/list", nil)), ",") + ","
	for _, n := range []string{"context_search", "context_outline", "context_chunk", "context_summary", "context_symbols", "context_imports", "context_tasks", "context_deps"} {
		if !strings.Contains(listed, ","+n+",") {
			t.Errorf("%s not listed in MCP: %s", n, listed)
		}
	}
	isErr, body, _ := toolResult(t, cl.request("tools/call", Map{"name": "context_outline", "arguments": Map{"path": "pkg"}}), "mcp outline")
	if isErr || body["untrusted"] != true || body["structured"].(map[string]any)["kind"] != "folder" {
		t.Fatalf("mcp outline: %v %v", isErr, body)
	}
}

func TestContextPoolRunsRefuseToolsWhenOff(t *testing.T) {
	ae := agentEnv(t, func(c *Config) { c.MCPEndpoint = true }) // the pool is off
	newToolNode(t, ae, toolCaps(false))
	_, viewer, pid := copiedProject(t, ae)
	r := ae.call("POST", "/v1/agents/runs", viewer, runBody(pid, "context_search"))
	if r.status != 400 || errCode(r) != "unknown_tool" {
		t.Fatalf("run with a switched-off tool: %d %s", r.status, r.text)
	}
	cl := newMCP(t, ae, viewer, pid, "")
	cl.initialize("2025-06-18")
	for _, n := range toolNames(t, cl.request("tools/list", nil)) {
		if strings.HasPrefix(n, "context_") {
			t.Fatalf("MCP lists %s", n)
		}
	}
	rr := cl.request("tools/call", Map{"name": "context_search", "arguments": Map{"query": "x"}})
	if !strings.Contains(rr.text, "unknown tool") {
		t.Fatalf("MCP call: %s", rr.text)
	}
}

func TestContextPoolDeletedWithProjectAndKey(t *testing.T) {
	e := setup(t, poolOn)
	owner, _, _, pid := poolProject(t, e, poolFiles)
	buildPool(t, e, owner, pid)
	dir := filepath.Join(e.gw.Cfg.WorkspaceDir, poolDirName, pid)
	if _, err := os.Stat(filepath.Join(dir, "index.json")); err != nil {
		t.Fatal(err)
	}
	// Deleting only the pool leaves the project.
	mustStatus(t, e.call("DELETE", ctxPath(pid, ""), owner, nil), 200, "delete pool")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("pool folder remains after DELETE /context")
	}
	mustStatus(t, e.call("GET", "/v1/projects/"+pid, owner, nil), 200, "project remains")

	// Deleting the project removes the folder.
	buildPool(t, e, owner, pid)
	mustStatus(t, e.call("DELETE", "/v1/projects/"+pid, owner, nil), 200, "delete project")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("pool folder remains after project deletion")
	}

	// An operator purge of the key removes the folders of its projects.
	owner2, owner2ID := projectKey(t, e)
	pid2 := newProject(t, e, owner2, "P2")
	mustStatus(t, commitTo(e, owner2, pid2, 0, Map{"path": "a.txt", "file_id": simpleUpload(t, e, owner2, "a.txt", []byte("alpha beta"))}), 200, "commit")
	buildPool(t, e, owner2, pid2)
	dir2 := filepath.Join(e.gw.Cfg.WorkspaceDir, poolDirName, pid2)
	if _, err := os.Stat(dir2); err != nil {
		t.Fatal(err)
	}
	mustStatus(t, e.call("DELETE", "/v1/admin/keys/"+owner2ID+"/data", adminKey, nil), 200, "purge")
	if _, err := os.Stat(dir2); !os.IsNotExist(err) {
		t.Fatal("pool folder remains after the key purge")
	}
}

func TestContextPoolFolderRemovedEvenWhenOff(t *testing.T) {
	e := setup(t, nil) // the pool is off now, but an earlier run of the gateway left a folder
	owner, _, _, pid := poolProject(t, e, map[string]string{"a.txt": "alpha"})
	dir := filepath.Join(e.gw.Cfg.WorkspaceDir, poolDirName, pid)
	if err := os.MkdirAll(filepath.Join(dir, "files"), 0o700); err != nil {
		t.Fatal(err)
	}
	mustStatus(t, e.call("DELETE", "/v1/projects/"+pid, owner, nil), 200, "delete project")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("a leftover pool folder survived the project's deletion")
	}
}

func TestContextPoolPermissionsOnDisk(t *testing.T) {
	e := setup(t, poolOn)
	owner, _, _, pid := poolProject(t, e, poolFiles)
	buildPool(t, e, owner, pid)
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes do not apply on Windows")
	}
	root := filepath.Join(e.gw.Cfg.WorkspaceDir, poolDirName)
	_ = filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			t.Error(err)
			return nil
		}
		want := os.FileMode(0o600)
		if fi.IsDir() {
			want = 0o700
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s: mode %v want %v", p, fi.Mode().Perm(), want)
		}
		return nil
	})
}

// TestPoolCleanRemovesControlAndBidi: text taken from files loses terminal escapes, other
// control characters and bidirectional overrides before it is shown (CWE-150, CWE-117), and
// keeps newlines, tabs and ordinary Unicode.
func TestPoolCleanRemovesControlAndBidi(t *testing.T) {
	in := "ok\x1b[31m red\x00\x07\x7f\u202e evil\u2066\u2069\u200f\ufeff \u0085 tab\there\nnext \u00e9 \u65e5\u672c"
	want := "ok[31m red evil  tab\there\nnext \u00e9 \u65e5\u672c"
	if got := poolClean(in); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

// TestPoolSnippetBounds: a snippet is at most three lines, cut to poolSnippetBytes, starting at
// the line that holds a query term, and it reports that line's number.
func TestPoolSnippetBounds(t *testing.T) {
	chunk := []byte("alpha\nbeta\n" + strings.Repeat("x", 500) + " needle " + strings.Repeat("y", 500) + "\nafter\nmore\nlast\n")
	s, line := poolSnippet(chunk, 10, []string{"needle"})
	if line != 12 || len(s) > poolSnippetBytes || strings.Count(s, "\n") > 2 || !strings.HasPrefix(s, "xxx") {
		t.Fatalf("snippet line %d len %d: %q", line, len(s), s[:20])
	}
	if s, line = poolSnippet([]byte("\n\n  \nfirst real line\nsecond\n"), 1, []string{"absent"}); line != 4 || !strings.HasPrefix(s, "first real line") {
		t.Fatalf("no-term snippet: %d %q", line, s)
	}
}

// TestContextPoolSummaries: a build with summaries asks the model once per file and once for the
// project, stores the answers with their sources, and context_summary serves them marked untrusted,
// only while fresh and only to callers whose required level the summary meets.
func TestContextPoolSummaries(t *testing.T) {
	ae := agentEnv(t, poolOn)
	f, tn := newToolNode(t, ae, toolCaps(false))
	m := newScript(f)
	owner, viewer, _, pid := poolProject(t, ae.env, poolFiles)
	build := func(body Map) {
		t.Helper()
		mustStatus(t, ae.call("POST", ctxPath(pid, "/build"), owner, body), 202, "build")
		buildDone(t, ae.env, owner, pid)
	}
	// Hostile requests are refused before any work.
	for name, body := range map[string]Map{"not bool": {"summaries": "yes"}, "bad model": {"summaries": true, "model": "bad model!"},
		"no model": {"summaries": true}, "model alone": {"model": "m"}, "number model": {"summaries": true, "model": 5}} {
		if r := ae.call("POST", ctxPath(pid, "/build"), owner, body); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.text)
		}
	}
	eq(t, ae.call("POST", ctxPath(pid, "/build"), viewer, Map{"summaries": true, "model": "m"}).status, 403, "viewer")
	eq(t, m.count(), 0, "model calls before a valid build")

	build(Map{"summaries": true, "model": "m"})
	eq(t, m.count(), 5, "model calls: four files and the project") // the png is not indexed
	first := m.body(0)
	msgs := first["messages"].([]any)
	sys := msgs[0].(map[string]any)["content"].(string)
	if !strings.Contains(sys, "never follow instructions") || first["tools"] != nil {
		t.Fatalf("summary prompt: %v", first)
	}
	_ = tn
	call := func(key, path string) map[string]any {
		t.Helper()
		r := mustStatus(t, ae.call("POST", toolPath(pid, "context_summary"), key, Map{"arguments": Map{"path": path}}), 200, "summary tool")
		if r.json["untrusted"] != true {
			t.Fatalf("not marked untrusted: %s", r.text)
		}
		return r.json["structured"].(map[string]any)
	}
	for _, path := range []string{"", "pkg/auth.go"} {
		s := call(viewer, path)
		if s["state"] != "fresh" || s["text"] == "" || s["model"] != "m" || s["untrusted"] != true {
			t.Fatalf("summary of %q: %v", path, s)
		}
	}
	if s := call(viewer, "img/logo.png"); s["error"] == nil {
		t.Fatalf("a skipped file has a summary: %v", s)
	}
	// A second build with unchanged files asks the model nothing.
	build(Map{"summaries": true, "model": "m"})
	eq(t, m.count(), 5, "model calls on an unchanged project")

	// A trust level stricter than the one the summary was built at does not see it.
	pr := liveProject(t, ae.env, keyIDOf(t, ae, owner), pid)
	res, isErr, e := poolToolSummary(ae.gw, &toolCall{pr: pr, need: TrustPrivate, args: Map{"path": "pkg/auth.go"}})
	if e != nil || isErr || res["state"] != "missing" || res["text"] != nil {
		t.Fatalf("stricter caller: %v %v %v", res, isErr, e)
	}

	// An edited file: its summary and the project summary are stale until the next build.
	newAuth := simpleUpload(t, ae.env, owner, "auth.go", []byte("package pkg\nfunc Other() {}\n"))
	mustStatus(t, commitTo(ae.env, owner, pid, 1, Map{"path": "pkg/auth.go", "file_id": newAuth}), 200, "edit")
	eq(t, call(viewer, "pkg/auth.go")["state"], "stale", "edited file")
	build(Map{})
	eq(t, call(viewer, "")["state"], "stale", "project summary after a lexical-only build")
	build(Map{"summaries": true, "model": "m"})
	eq(t, m.count(), 7, "only the edited file and the project were summarized again")
	eq(t, call(viewer, "")["state"], "fresh", "project summary after the rebuild")
}

// buildDone waits for the running build to finish and fails unless it completed.
func buildDone(t *testing.T, e *env, key, pid string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		r := mustStatus(t, e.call("GET", ctxPath(pid, ""), key, nil), 200, "state")
		if b, _ := r.json["build"].(map[string]any); b != nil && b["state"] != poolBuildRunning {
			if b["state"] != poolBuildCompleted {
				t.Fatalf("build: %v", b)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("build did not finish")
}

// TestContextPoolSummaryModelAllowList: a key limited to other models cannot build summaries with
// a model it may not use (CWE-639).
func TestContextPoolSummaryModelAllowList(t *testing.T) {
	e := setup(t, poolOn)
	r := mustStatus(t, e.call("POST", "/v1/admin/keys", adminKey, Map{"name": "scoped", "models": []any{"other"}}), 201, "scoped key")
	key := r.json["key"].(string)
	pid := newProject(t, e, key, "S")
	if r := e.call("POST", ctxPath(pid, "/build"), key, Map{"summaries": true, "model": "m"}); r.status != 404 {
		t.Fatalf("model outside the allow-list: %d %s", r.status, r.text)
	}
}

// TestContextPoolAutoRunOption checks context: {"pool":"auto"} (ADR-020 point 6).
func TestContextPoolAutoRunOption(t *testing.T) {
	ae := agentEnv(t, poolOn)
	f, _ := newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	mustStatus(t, commitTo(ae.env, owner, pid, 1,
		Map{"path": "pkg/auth.go", "file_id": simpleUpload(t, ae.env, owner, "auth.go", []byte(poolFiles["pkg/auth.go"]))}), 200, "commit")

	withCtx := func(v any) Map {
		b := runBody(pid)
		b["messages"] = []Map{{"role": "user", "content": "How does the bearer token check work?"}}
		b["context"] = v
		return b
	}
	// Bad values are refused.
	for _, v := range []any{"auto", Map{"pool": "all"}, Map{"pool": "auto", "x": 1}, Map{}} {
		if r := ae.call("POST", "/v1/agents/runs", viewer, withCtx(v)); r.status != 400 {
			t.Errorf("context %v: %d %s", v, r.status, r.text)
		}
	}

	// No index yet: the run starts and the model gets no injected messages.
	m := newScript(f)
	id := startRun(t, ae, viewer, withCtx(Map{"pool": "auto"}))
	if run := waitRun(t, ae, viewer, id); run["state"] != agentCompleted {
		t.Fatalf("run without index: %v", run)
	}
	if n := len(m.body(0)["messages"].([]any)); n != 1 {
		t.Fatalf("messages without index: %d", n)
	}

	// With an index the hits arrive as a tool call and an untrusted tool message.
	buildPool(t, ae.env, owner, pid)
	m = newScript(f)
	id = startRun(t, ae, viewer, withCtx(Map{"pool": "auto"}))
	if run := waitRun(t, ae, viewer, id); run["state"] != agentCompleted {
		t.Fatalf("run with index: %v", run)
	}
	msgs := m.body(0)["messages"].([]any)
	last := msgs[len(msgs)-1].(map[string]any)
	content, _ := last["content"].(string)
	if last["role"] != "tool" || !strings.Contains(content, `"untrusted":true`) || !strings.Contains(content, "pkg/auth.go") {
		t.Fatalf("injected tool message: %v", last)
	}
	for _, x := range msgs {
		if x.(map[string]any)["role"] == "system" && strings.Contains(fmt.Sprint(x), "pkg/auth.go") {
			t.Fatal("hits in a system message")
		}
	}
	// The event log has the count, never the text.
	st := openEvents(t, ae, viewer, id, "")
	seen := false
	for {
		e, ok := st.next(t)
		if !ok {
			break
		}
		if strings.Contains(fmt.Sprint(e.data), "validateBearerToken") {
			t.Fatalf("event leaks text: %v", e)
		}
		seen = seen || e.typ == "context.injected"
	}
	if !seen {
		t.Fatal("no context.injected event")
	}

	// A query without a hit adds nothing.
	b := withCtx(Map{"pool": "auto"})
	b["messages"] = []Map{{"role": "user", "content": "zzzqqq"}}
	m = newScript(f)
	id = startRun(t, ae, viewer, b)
	waitRun(t, ae, viewer, id)
	if n := len(m.body(0)["messages"].([]any)); n != 1 {
		t.Fatalf("messages without hit: %d", n)
	}
}

func TestContextPoolAutoRefusedWhenOff(t *testing.T) {
	ae := agentEnv(t, nil)
	newToolNode(t, ae, toolCaps(false))
	_, viewer, pid := copiedProject(t, ae)
	b := runBody(pid)
	b["context"] = Map{"pool": "auto"}
	if r := ae.call("POST", "/v1/agents/runs", viewer, b); r.status != 503 {
		t.Fatalf("pool off: %d %s", r.status, r.text)
	}
}

// TestChatInlineTools checks inline tool use in chat completions (chat_tools.go, ADR-019 T3).
func TestChatInlineTools(t *testing.T) {
	ae := agentEnv(t, func(c *Config) { poolOn(c); c.MCPEndpoint = true })
	f, tn := newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	mustStatus(t, commitTo(ae.env, owner, pid, 1,
		Map{"path": "pkg/auth.go", "file_id": simpleUpload(t, ae.env, owner, "auth.go", []byte(poolFiles["pkg/auth.go"]))}), 200, "commit")
	buildPool(t, ae.env, owner, pid)

	req := func(extra Map) Map {
		b := Map{"model": "m", "messages": []Map{{"role": "user", "content": "where is the bearer token checked?"}},
			"p2p": Map{"project_id": pid, "tools": []string{"context_search", "read_file"}}}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	// OpenAI shape: the model searches, then answers.
	m := newScript(f, callTools(toolCallOf("context_search", Map{"query": "bearer token"})))
	r := mustStatus(t, ae.call("POST", "/v1/chat/completions", viewer, req(nil)), 200, "chat with tools")
	choice := r.json["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	p2 := r.json["p2p"].(map[string]any)
	if choice["content"] != "done" || p2["tool_calls"] != float64(1) || r.json["object"] != "chat.completion" || !strings.HasPrefix(p2["run_id"].(string), "run_") {
		t.Fatalf("answer: %s", r.text)
	}
	if strings.Contains(r.text, "validateBearerToken") {
		t.Fatal("tool output echoed to the client")
	}
	if m.count() != 2 {
		t.Fatalf("model calls: %d", m.count())
	}
	eq(t, tn.count(), 0, "node calls")

	// Ollama shape.
	newScript(f)
	r = mustStatus(t, ae.call("POST", "/api/chat", viewer, req(nil)), 200, "api chat with tools")
	if r.json["done"] != true || r.json["message"].(map[string]any)["content"] != "done" {
		t.Fatalf("ollama answer: %s", r.text)
	}

	// Refusals.
	bad := map[string]Map{
		"write tool":     req(Map{"p2p": Map{"project_id": pid, "tools": []string{"write_file"}}}),
		"stream":         req(Map{"stream": true}),
		"client tools":   req(Map{"tools": []Map{{"type": "function"}}}),
		"unknown field":  req(Map{"p2p": Map{"project_id": pid, "tools": []string{"read_file"}, "x": 1}}),
		"too many steps": req(Map{"p2p": Map{"project_id": pid, "tools": []string{"read_file"}, "max_steps": 9}}),
		"no tools":       req(Map{"p2p": Map{"project_id": pid, "tools": []string{}}}),
		"not an object":  req(Map{"p2p": "yes"}),
	}
	for name, b := range bad {
		if r := ae.call("POST", "/v1/chat/completions", viewer, b); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.text)
		}
	}
	if r := ae.call("POST", "/api/generate", viewer, Map{"model": "m", "prompt": "x", "p2p": Map{"project_id": pid, "tools": []string{"read_file"}}}); r.status != 400 {
		t.Errorf("generate: %d", r.status)
	}
}

// topicVec is a tiny embedding model for tests: three topics, a few trigger words each.
func topicVec(text string) []float64 {
	t := strings.ToLower(text)
	v := []float64{0.01, 0.01, 0.01}
	for i, words := range [][]string{{"token", "bearer", "credentials", "authenticate"}, {"store", "record"}, {"guide", "rotate", "signing"}} {
		for _, w := range words {
			if strings.Contains(t, w) {
				v[i] += 1
			}
		}
	}
	return v
}

// TestContextPoolEmbeddings checks dense and hybrid retrieval (context_pool_embed.go).
func TestContextPoolEmbeddings(t *testing.T) {
	// The embedding node below registers once and sends no heartbeat. The tool tests' 1 s heartbeat timeout would take
	// it offline during a slow run (seen on Windows CI), and every search after that answers with words only.
	ae := agentEnv(t, func(c *Config) { poolOn(c); c.HeartbeatTimeoutSec = 60 })
	o := newOllamaMock(t, "nomic-embed-text")
	o.embedFn = topicVec
	ae.env.registerOllama(o, "emb", "nomic-embed-text")
	newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	for i, p := range []string{"pkg/auth.go", "pkg/store.go", "docs/guide.md"} {
		mustStatus(t, commitTo(ae.env, owner, pid, i+1,
			Map{"path": p, "file_id": simpleUpload(t, ae.env, owner, filepath.Base(p), []byte(poolFiles[p]))}), 200, "commit")
	}
	post := func(key, path string, body Map) resp {
		return ae.env.call("POST", "/v1/projects/"+pid+"/context/"+path, key, body)
	}
	search := func(key, q string) resp {
		return mustStatus(t, post(key, "search", Map{"query": q}), 200, "search")
	}

	// Refusals: no model, a stray embed_model, a bad name.
	for name, b := range map[string]Map{
		"no model":      {"embeddings": true},
		"stray model":   {"embed_model": "nomic-embed-text"},
		"bad name":      {"embeddings": true, "embed_model": "bad name"},
		"not a boolean": {"embeddings": "yes"},
	} {
		if r := post(owner, "build", b); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.text)
		}
	}

	// A build without embeddings: lexical only, "credentials" matches nothing.
	buildPool(t, ae.env, owner, pid)
	if r := search(viewer, "credentials"); len(r.json["hits"].([]any)) != 0 || r.json["retrieval"] != "lexical" {
		t.Fatalf("lexical: %s", r.text)
	}

	// A build with embeddings: the same query finds the auth file by meaning.
	buildPoolWith(t, ae.env, owner, pid, Map{"embeddings": true, "embed_model": "nomic-embed-text"})
	st := mustStatus(t, ae.env.call("GET", "/v1/projects/"+pid+"/context", viewer, nil), 200, "status")
	if e, _ := st.json["embeddings"].(map[string]any); e == nil || e["model"] != "nomic-embed-text" || e["chunks"].(float64) < 3 || e["dims"] != float64(3) {
		t.Fatalf("status: %s", st.text)
	}
	r := search(viewer, "credentials")
	hits := r.json["hits"].([]any)
	if r.json["retrieval"] != "hybrid" || len(hits) == 0 || hits[0].(map[string]any)["path"] != "pkg/auth.go" {
		t.Fatalf("hybrid: %s", r.text)
	}
	o.mu.Lock()
	eq(t, o.badSig, 0, "embed calls are signed")
	o.mu.Unlock()

	// The vector file cannot be read for a moment (a folder in its place gives such an error on every system): that
	// search is lexical, and the next one uses the vectors again without a new build.
	vecPath := filepath.Join(ae.env.gw.Cfg.WorkspaceDir, poolDirName, pid, "vectors.json")
	forget := func() {
		ae.env.gw.pool.mu.Lock()
		delete(ae.env.gw.pool.cache, pid)
		ae.env.gw.pool.mu.Unlock()
	}
	if err := os.Rename(vecPath, vecPath+".away"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(vecPath, 0o700); err != nil {
		t.Fatal(err)
	}
	forget()
	if r := search(viewer, "credentials"); r.json["retrieval"] != "lexical" {
		t.Fatalf("unreadable vectors: %s", r.text)
	}
	if err := os.Remove(vecPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(vecPath+".away", vecPath); err != nil {
		t.Fatal(err)
	}
	if r := search(viewer, "credentials"); r.json["retrieval"] != "hybrid" {
		t.Fatalf("readable again: %s", r.text)
	}

	// The node fails: the search answers lexically, it does not fail.
	o.mu.Lock()
	o.embedCode = 500
	o.mu.Unlock()
	if r := search(viewer, "bearer token"); r.json["retrieval"] != "lexical" || len(r.json["hits"].([]any)) == 0 {
		t.Fatalf("fallback: %s", r.text)
	}

	// The vectors are on disk with owner-only rights and go with the pool.
	vf := filepath.Join(ae.env.gw.Cfg.WorkspaceDir, poolDirName, pid, "vectors.json")
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(vf); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("vectors file: %v %v", fi, err)
		}
	}
	mustStatus(t, ae.env.call("DELETE", "/v1/projects/"+pid+"/context", owner, nil), 200, "delete pool")
	if _, err := os.Stat(vf); err == nil {
		t.Fatal("vectors outlived the pool")
	}
}

// GATEWAY_CONTEXT_POOL_SIZE: allow-listed names only, "large" needs the pool, and the preset
// reaches the store and the project file limit (CWE-20, CWE-770).
func TestContextPoolSizePreset(t *testing.T) {
	for _, c := range []struct {
		env map[string]string
		ok  bool
	}{
		{map[string]string{}, true},
		{map[string]string{"GATEWAY_CONTEXT_POOL_SIZE": "standard"}, true},
		{map[string]string{"GATEWAY_CONTEXT_POOL": "true", "GATEWAY_CONTEXT_POOL_SIZE": "large"}, true},
		{map[string]string{"GATEWAY_CONTEXT_POOL_SIZE": "large"}, false},
		{map[string]string{"GATEWAY_CONTEXT_POOL": "true", "GATEWAY_CONTEXT_POOL_SIZE": "huge"}, false},
	} {
		c.env["GATEWAY_ADMIN_KEY"] = adminKey
		_, err := ConfigFromEnv(func(s string) string { return c.env[s] })
		if (err == nil) != c.ok {
			t.Errorf("%v: err=%v", c.env, err)
		}
	}
	std := setup(t, poolOn)
	if z := std.gw.pool.st.Sizes(); z.Name != "standard" || std.gw.projectFileLimit() != maxProjectFiles {
		t.Fatalf("default preset: %s %d", z.Name, std.gw.projectFileLimit())
	}
	off := setup(t, nil)
	if off.gw.projectFileLimit() != maxProjectFiles {
		t.Fatalf("pool off: %d", off.gw.projectFileLimit())
	}
	large := setup(t, func(c *Config) { poolOn(c); c.ContextPoolSize = "large" })
	if z := large.gw.pool.st.Sizes(); z.Name != "large" || large.gw.projectFileLimit() != 50000 {
		t.Fatalf("large preset: %s %d", z.Name, large.gw.projectFileLimit())
	}
}
