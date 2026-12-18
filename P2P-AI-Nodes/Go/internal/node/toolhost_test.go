package node

// toolhost_test.go covers the tool host (toolhost.go) and the workspace_tool command
// (workspace_tool.go). The real fs-workspace toolkit and a fake MCP server (written below)
// run under the same Node.js command line the node uses in production. Tests skip when no
// Node.js 22.13+ is on the PATH.
//
// Hostile and failure cases: a wrong manifest, server name or Node.js version; a toolkit
// that hangs, crashes, floods its output, sends non-text content, asks the node for
// sampling, or tries to read outside its folders, read the environment or use the network;
// a crash loop; and, through the signed command, bad workspace ids, links, traversal paths,
// read-only mode, a busy workspace and the policy gate.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// nodeForTests returns an absolute Node.js 22.13+ binary, or skips the test.
func nodeForTests(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is not installed")
	}
	if p, err = filepath.Abs(p); err != nil {
		t.Skip("Node.js path")
	}
	if _, err := nodeVersion(p); err != nil {
		t.Skipf("Node.js unusable here: %v", err)
	}
	return p
}

func toolCfg(bin string) MCPHostConfig {
	return MCPHostConfig{Enabled: true, NodePath: bin, CallTimeoutS: 10, MaxConcurrent: 4, MaxOutputBytes: 1 << 20, NetworkIsolation: "auto"}
}

func toolWM(t *testing.T) *WorkspaceManager {
	t.Helper()
	wm, err := NewWorkspaceManager(t.TempDir(), DefaultWorkspaceLimits())
	if err != nil {
		t.Fatal(err)
	}
	return wm
}

func TestFsWorkspaceManifestPinned(t *testing.T) {
	bin := nodeForTests(t)
	wm := toolWM(t)
	kit := fsWorkspaceKit()
	dir, err := kit.extract(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, _ := filepath.EvalSymlinks(wm.rootPath)
	h := &ToolHost{cfg: toolCfg(bin), kit: kit, root: root, limits: wm.limits, nodeBin: bin, kitDir: dir}
	p, err := h.start(false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { p.kill(); <-p.done }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := p.request(ctx, "initialize", map[string]any{"protocolVersion": mcpProtocolVersion, "capabilities": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	raw, err := p.request(ctx, "tools/list", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	var list struct{ Tools []json.RawMessage }
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	got, names, err := manifestOf(list.Tools)
	if err != nil {
		t.Fatal(err)
	}
	if got != fsWorkspaceManifestSHA256 {
		t.Fatalf("fs-workspace manifest changed: pinned %s, toolkit %s (bump the toolkit version and pin the new digest)", fsWorkspaceManifestSHA256, got)
	}
	if strings.Join(names, ",") != strings.Join(kit.toolNames(), ",") {
		t.Fatalf("tool names %v, Go table %v", names, kit.toolNames())
	}
}

// fakeKitJS is a misbehaving MCP server used to test the supervisor; __TOOLS__ is replaced
// by the tool list.
const fakeKitJS = `
import { readFileSync } from "node:fs";
import net from "node:net";
const TOOLS = __TOOLS__;
const cancelled = [];
let asked = null;
let deaf = false;
let buf = "";
const send = (m) => process.stdout.write(JSON.stringify(m) + "\n");
const res = (id, s) => send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: JSON.stringify(s) }], structuredContent: s, isError: false } });
process.stdin.on("data", (d) => {
  buf += d;
  let i;
  while ((i = buf.indexOf("\n")) >= 0) {
    const line = buf.slice(0, i);
    buf = buf.slice(i + 1);
    if (line) handle(JSON.parse(line));
  }
});
function handle(m) {
  if (m.method === undefined) { if (m.id === "ask-1") asked = m; return; }
  if (m.method === "initialize") return send({ jsonrpc: "2.0", id: m.id, result: { protocolVersion: "__PROTO__", capabilities: { tools: {} }, serverInfo: { name: "fake-kit", version: "9.9.9" } } });
  if (m.method === "ping") { if (!deaf) send({ jsonrpc: "2.0", id: m.id, result: {} }); return; }
  if (m.method === "tools/list") return send({ jsonrpc: "2.0", id: m.id, result: { tools: TOOLS } });
  if (m.method === "notifications/cancelled") { cancelled.push(m.params.requestId); return; }
  if (m.method !== "tools/call") return;
  const a = m.params.arguments || {};
  switch (m.params.name) {
    case "echo": process.stdout.write("not json\n"); return res(m.id, { args: a, meta: m.params._meta, cancelled, pid: process.pid });
    case "sleep": return;
    case "deaf": deaf = true; return res(m.id, { pid: process.pid });
    case "big": return res(m.id, { blob: "x".repeat(a.n) });
    case "crash": process.exit(7);
    case "ask": send({ jsonrpc: "2.0", id: "ask-1", method: "sampling/createMessage", params: {} }); setTimeout(() => res(m.id, { asked }), 300); return;
    case "image": return send({ jsonrpc: "2.0", id: m.id, result: { content: [{ type: "image", data: "AA==", mimeType: "image/png" }] } });
    case "env": return res(m.id, { env: Object.keys(process.env).sort() });
    case "readfile": try { readFileSync(a.path); return res(m.id, { read: true }); } catch (e) { return res(m.id, { error: e.code }); }
    case "net": { const s = net.connect(a.port, "127.0.0.1"); s.on("connect", () => { s.destroy(); res(m.id, { connected: true }); }); s.on("error", (e) => res(m.id, { error: e.code })); return; }
    case "rpcerr": return send({ jsonrpc: "2.0", id: m.id, error: { code: -32602, message: "bad" } });
    case "text": return send({ jsonrpc: "2.0", id: m.id, result: { content: [{ type: "text", text: "a" }, { type: "text", text: "b" }] } });
    case "many": return send({ jsonrpc: "2.0", id: m.id, result: { content: Array.from({ length: 17 }, () => ({ type: "text", text: "x" })) } });
    case "stderr": process.stderr.write("line\u0007with\u001bcontrol\n".repeat(30)); return res(m.id, {});
  }
}
`

var fakeToolNames = []string{"ask", "big", "crash", "deaf", "echo", "env", "image", "many", "net", "readfile", "rpcerr", "sleep", "stderr", "text"}

// fakeKit builds the fake toolkit; manifest "" pins its real digest.
func fakeKit(t *testing.T, manifest, server string) *toolkit {
	t.Helper()
	var tools []json.RawMessage
	specs := map[string]toolSpec{}
	for _, n := range fakeToolNames {
		b, _ := json.Marshal(map[string]any{"name": n, "description": "fake", "inputSchema": map[string]any{"type": "object"}})
		tools = append(tools, b)
		specs[n] = toolSpec{}
	}
	digest, _, err := manifestOf(tools)
	if err != nil {
		t.Fatal(err)
	}
	if manifest == "" {
		manifest = digest
	}
	list, _ := json.Marshal(tools)
	js := strings.Replace(fakeKitJS, "__TOOLS__", string(list), 1)
	js = strings.Replace(js, "__PROTO__", "2025-06-18", 1)
	return &toolkit{Name: "fake", Version: "9.9.9", ServerName: server, Entry: "fake.mjs",
		Files: map[string][]byte{"fake.mjs": []byte(js)}, Manifest: manifest, Tools: specs}
}

func call(t *testing.T, h *ToolHost, tool string, args map[string]any, d time.Duration) (*ToolResult, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return h.Call(ctx, "ws1", tool, args)
}

func codeOf(err error) string {
	if se, ok := err.(*syncErr); ok {
		return se.code
	}
	return ""
}

func waitReady(t *testing.T, h *ToolHost) {
	t.Helper()
	waitFor(t, h.Ready)
}

func TestToolHostNodeChecks(t *testing.T) {
	wm := toolWM(t)
	for _, p := range []string{"", "node", filepath.Join(t.TempDir(), "missing")} {
		if _, err := NewToolHost(toolCfg(p), wm, fsWorkspaceKit()); err == nil {
			t.Fatalf("node_path %q accepted", p)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	dir := t.TempDir()
	script := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// These two are refused before anything runs, with their own reason.
	for name, want := range map[string]string{
		script("noexec", "echo v22.13.0", 0o644): "not executable",
		dir:                                      "not a regular file",
	} {
		if _, err := NewToolHost(toolCfg(name), wm, fsWorkspaceKit()); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v (want %q)", name, err, want)
		}
	}
	// The rest run as fake node binaries, which a temporary folder mounted noexec (as in
	// the hardened container) does not allow.
	if exec.Command(script("probe", "exit 0", 0o755)).Run() != nil {
		t.Log("the temporary folder does not allow running files; skipping the fake node binaries")
		return
	}
	for name, p := range map[string]string{
		"old":     script("old", "echo v22.12.0", 0o755),
		"junk":    script("junk", "echo hello", 0o755),
		"fails":   script("fails", "exit 3", 0o755),
		"veryold": script("veryold", "echo v20.11.1", 0o755),
	} {
		_, err := NewToolHost(toolCfg(p), wm, fsWorkspaceKit())
		if err == nil {
			t.Fatalf("%s node binary accepted", name)
		}
		if strings.HasSuffix(name, "old") && !strings.Contains(err.Error(), "needs Node.js 22.13") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := NewToolHost(MCPHostConfig{NodePath: "/x", CallTimeoutS: 1, MaxConcurrent: 1, MaxOutputBytes: 1 << 16, NetworkIsolation: "required"}, nil, fsWorkspaceKit()); err == nil {
		t.Fatal("no workspace manager accepted")
	}
}

func TestToolHostHandshakeChecks(t *testing.T) {
	bin := nodeForTests(t)
	wm := toolWM(t)
	if _, err := NewToolHost(toolCfg(bin), wm, fakeKit(t, strings.Repeat("0", 64), "fake-kit")); err == nil || !strings.Contains(err.Error(), "pinned digest") {
		t.Fatalf("wrong manifest: %v", err)
	}
	if _, err := NewToolHost(toolCfg(bin), wm, fakeKit(t, "", "other-kit")); err == nil || !strings.Contains(err.Error(), "expected server") {
		t.Fatalf("wrong server: %v", err)
	}
	kit := fakeKit(t, "", "fake-kit")
	kit.Version = "1.0.0"
	if _, err := NewToolHost(toolCfg(bin), wm, kit); err == nil {
		t.Fatal("wrong version accepted")
	}
	// Folders whose names Node.js flags would misread are refused.
	odd := filepath.Join(t.TempDir(), "a,b")
	if err := os.MkdirAll(odd, 0o700); err != nil {
		t.Fatal(err)
	}
	owm, _ := NewWorkspaceManager(odd, DefaultWorkspaceLimits())
	if _, err := NewToolHost(toolCfg(bin), owm, fsWorkspaceKit()); err == nil || !strings.Contains(err.Error(), "must not contain") {
		t.Fatalf("workspace root with a comma: %v", err)
	}
	// An MCP version the node does not speak is refused.
	old := fakeKit(t, "", "fake-kit")
	old.Files["fake.mjs"] = []byte(strings.Replace(string(old.Files["fake.mjs"]), `"2025-06-18"`, `"2024-11-05"`, 1))
	if _, err := NewToolHost(toolCfg(bin), wm, old); err == nil || !strings.Contains(err.Error(), "MCP version") {
		t.Fatalf("old protocol: %v", err)
	}
}

func TestToolHostSupervision(t *testing.T) {
	bin := nodeForTests(t)
	oldPing, oldBackoff := pingEvery, restartBackoff
	pingEvery, restartBackoff = time.Hour, 10*time.Millisecond
	t.Cleanup(func() { pingEvery, restartBackoff = oldPing, oldBackoff })
	wm := toolWM(t)
	if err := os.MkdirAll(filepath.Join(wm.rootPath, "ws1"), 0o700); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(wm.rootPath, "ws1", "in.txt")
	secret := filepath.Join(t.TempDir(), "node.key")
	for _, p := range []string{inside, secret} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := toolCfg(bin)
	cfg.MaxOutputBytes = 64 << 10
	cfg.MaxConcurrent = 2
	h, err := NewToolHost(cfg, wm, fakeKit(t, "", "fake-kit"))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	kitDir := h.kitDir

	// Arguments and the workspace reach the toolkit; non-JSON lines are ignored.
	r, err := call(t, h, "echo", map[string]any{"q": "hi"}, 5*time.Second)
	if err != nil || r.Structured["args"].(map[string]any)["q"] != "hi" || r.Structured["meta"].(map[string]any)[toolMetaWorkspace] != "ws1" {
		t.Fatalf("echo: %v %v", r, err)
	}
	pid := r.Structured["pid"]

	// The environment is the fixed minimal one (toolEnv): LANG and TZ, and on Windows also
	// SystemRoot, which the C runtime needs. The toolkit reports the names sorted.
	want := []any{"LANG", "TZ"}
	if runtime.GOOS == "windows" && os.Getenv("SystemRoot") != "" {
		want = []any{"LANG", "SystemRoot", "TZ"}
	}
	r, _ = call(t, h, "env", nil, 5*time.Second)
	env := r.Structured["env"].([]any)
	if h.Describe()["network_isolated"] == true && len(containedExtraEnv) > 0 {
		// Windows AppContainer: the folder variables it needs are passed too (toolhost_windows.go).
		var kept []any
		for _, k := range env {
			if !slices.Contains(containedExtraEnv, k.(string)) {
				kept = append(kept, k)
			}
		}
		env = kept
	}
	if fmt.Sprint(env) != fmt.Sprint(want) {
		t.Fatalf("environment: %v, want %v", env, want)
	}
	// The permission model: the workspace root is readable, a key file elsewhere is not.
	// Use h.root (canonical long path) so Windows 8.3 short paths (e.g. RUNNER~1) match --allow-fs-read.
	if r, _ = call(t, h, "readfile", map[string]any{"path": filepath.Join(h.root, "ws1", "in.txt")}, 5*time.Second); r.Structured["read"] != true {
		t.Fatalf("read inside: %v", r.Structured)
	}
	if r, _ = call(t, h, "readfile", map[string]any{"path": secret}, 5*time.Second); r.Structured["error"] != "ERR_ACCESS_DENIED" {
		t.Fatalf("read outside: %v", r.Structured)
	}
	// Network: none when the namespace is available.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	defer ln.Close()
	r, _ = call(t, h, "net", map[string]any{"port": ln.Addr().(*net.TCPAddr).Port}, 5*time.Second)
	if h.Describe()["network_isolated"] == true {
		if r.Structured["connected"] == true || accepted.Load() != 0 {
			t.Fatalf("isolated toolkit reached the network: %v", r.Structured)
		}
	} else {
		t.Logf("network isolation not available here; toolkit network result: %v", r.Structured)
	}

	// Requests from the toolkit are refused; non-text content and JSON-RPC errors fail.
	if r, _ = call(t, h, "ask", nil, 5*time.Second); r.Structured["asked"].(map[string]any)["error"].(map[string]any)["code"] != float64(-32601) {
		t.Fatalf("sampling request: %v", r.Structured)
	}
	if _, err = call(t, h, "image", nil, 5*time.Second); codeOf(err) != "internal" {
		t.Fatalf("image content: %v", err)
	}
	if _, err = call(t, h, "rpcerr", nil, 5*time.Second); codeOf(err) != "invalid_argument" {
		t.Fatalf("json-rpc error: %v", err)
	}
	if r, err = call(t, h, "text", nil, 5*time.Second); err != nil || r.Text != "ab" || r.Structured != nil {
		t.Fatalf("text content: %v %v", r, err)
	}
	if _, err = call(t, h, "many", nil, 5*time.Second); codeOf(err) != "internal" {
		t.Fatalf("17 content blocks: %v", err)
	}
	// The toolkit's files cannot be changed by anyone but the owner, and not even by it.
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(kitDir)
		fst, _ := os.Stat(filepath.Join(kitDir, "fake.mjs"))
		if st.Mode().Perm() != 0o700 || fst.Mode().Perm() != 0o400 {
			t.Fatalf("toolkit folder %v, file %v", st.Mode(), fst.Mode())
		}
	}
	if _, err = call(t, h, "stderr", nil, 5*time.Second); err != nil {
		t.Fatalf("stderr flood: %v", err)
	}

	// A timeout sends notifications/cancelled for the request.
	if _, err = call(t, h, "sleep", nil, 200*time.Millisecond); codeOf(err) != "deadline_exceeded" {
		t.Fatalf("sleep: %v", err)
	}
	waitFor(t, func() bool {
		r, _ := call(t, h, "echo", nil, 5*time.Second)
		return r != nil && len(r.Structured["cancelled"].([]any)) == 1
	})
	// The concurrency cap: with both slots held, a third call is refused.
	done := make(chan struct{})
	for i := 0; i < 2; i++ {
		go func() { _, _ = call(t, h, "sleep", nil, time.Second); done <- struct{}{} }()
	}
	time.Sleep(200 * time.Millisecond)
	if _, err = call(t, h, "echo", nil, 100*time.Millisecond); codeOf(err) != "resource_exhausted" {
		t.Fatalf("over the concurrency cap: %v", err)
	}
	<-done
	<-done
	// Three timeouts in a row (the last two above and this one) restart the toolkit.
	if _, err = call(t, h, "sleep", nil, 100*time.Millisecond); codeOf(err) != "deadline_exceeded" {
		t.Fatalf("sleep: %v", err)
	}
	waitFor(t, func() bool {
		r, _ := call(t, h, "echo", nil, 2*time.Second)
		return r != nil && r.Structured["pid"] != pid
	})

	// An oversized result fails the call and restarts the toolkit.
	if _, err = call(t, h, "big", map[string]any{"n": 100000}, 5*time.Second); codeOf(err) != "resource_exhausted" {
		t.Fatalf("oversized result: %v", err)
	}
	waitReady(t, h)
	if r, err = call(t, h, "big", map[string]any{"n": 1000}, 5*time.Second); err != nil || len(r.Structured["blob"].(string)) != 1000 {
		t.Fatalf("after restart: %v", err)
	}

	// A crash fails the call; the supervisor restarts the toolkit.
	if _, err = call(t, h, "crash", nil, 5*time.Second); codeOf(err) != "unavailable" {
		t.Fatalf("crash: %v", err)
	}
	waitReady(t, h)
	if _, err = call(t, h, "echo", nil, 5*time.Second); err != nil {
		t.Fatalf("after crash: %v", err)
	}

	// A crash loop stops the supervisor: tools stay off.
	waitFor(t, func() bool {
		if h.Ready() {
			_, _ = call(t, h, "crash", nil, 5*time.Second)
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.state == "failed"
	})
	if _, err = call(t, h, "echo", nil, time.Second); codeOf(err) != "unavailable" {
		t.Fatalf("after the crash loop: %v", err)
	}
	h.Close()
	if _, err := os.Stat(kitDir); !os.IsNotExist(err) {
		t.Fatalf("toolkit folder left behind: %v", err)
	}
}

func TestToolHostPing(t *testing.T) {
	bin := nodeForTests(t)
	oldPing, oldTimeout := pingEvery, pingTimeout
	pingEvery, pingTimeout = 50*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { pingEvery, pingTimeout = oldPing, oldTimeout })
	h, err := NewToolHost(toolCfg(bin), toolWM(t), fakeKit(t, "", "fake-kit"))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	time.Sleep(300 * time.Millisecond) // several pings answered: still the same child
	h.mu.Lock()
	restarts := len(h.restarts)
	h.mu.Unlock()
	if restarts != 0 || !h.Ready() {
		t.Fatalf("restarts %d after answered pings", restarts)
	}
	// A child that stops answering pings is replaced.
	first, err := call(t, h, "deaf", nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return len(h.restarts) == 1 && h.state == "ready"
	})
	second, err := call(t, h, "deaf", nil, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if first.Structured["pid"] == nil || first.Structured["pid"] == second.Structured["pid"] {
		t.Fatal("the hung child was not replaced")
	}
}

// setupTools is setupSync with the tool host enabled (and extra mcp_host keys).
func setupTools(t *testing.T, mode string, extra map[string]any) (*MockGateway, *Node, string) {
	t.Helper()
	bin := nodeForTests(t)
	gw := NewMockGateway()
	ol := NewMockOllama(map[string]string{})
	t.Cleanup(func() { gw.Close(); ol.Close() })
	root := t.TempDir()
	mcp := map[string]any{"enabled": true, "node_path": bin}
	for k, v := range extra {
		mcp[k] = v
	}
	cfg := map[string]any{"node_name": "t", "gateway_url": gw.URL, "gateway_id": "gw-1",
		"gateway_public_key_hex": hexStr(gw.Pub), "identity_key_file": filepath.Join(t.TempDir(), "k"), "ollama_url": ol.URL,
		"status_listen": "", "hardware": map[string]any{"cpu_cores": 4, "ram_gb": 16}, "workspace_root": root, "max_cpu_util_pct": 100,
		"mcp_host": mcp}
	if mode != "" {
		cfg["mode"] = mode
	}
	raw, _ := json.Marshal(cfg)
	c, err := ParseConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	n, err := NewNode(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Shutdown)
	if err := n.Register(); err != nil {
		t.Fatal(err)
	}
	gw.mu.Lock()
	gw.Grant, gw.Files = testGrant, map[string][]byte{}
	gw.mu.Unlock()
	return gw, n, root
}

func toolBody(ws, tool string, args map[string]any) map[string]any {
	return map[string]any{"workspace_id": ws, "tool": tool, "arguments": args, "origin": "public"}
}

func TestWorkspaceToolCommand(t *testing.T) {
	gw, n, root := setupTools(t, "", nil)
	ws := gw.Caps["workspace"].(map[string]any)
	feats := ws["features"].([]any)
	if feats[len(feats)-1] != workspaceToolsFeature {
		t.Fatalf("features: %v", feats)
	}
	desc := ws["tools"].(map[string]any)
	if desc["toolkit"] != "fs-workspace" || desc["manifest_sha256"] != fsWorkspaceManifestSHA256 || len(desc["tools"].([]any)) != 16 {
		t.Fatalf("tools capability: %v", desc)
	}
	if err := os.MkdirAll(filepath.Join(root, "ws1", "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	seq := 0
	runTool := func(ws, tool string, args map[string]any) map[string]any {
		seq++
		return run(t, gw, n, "t"+string(rune('a'+seq%26))+strings.Repeat("x", seq/26), "workspace_tool", toolBody(ws, tool, args))
	}
	res := runTool("ws1", "write_file", map[string]any{"path": "src/main.go", "text": "package main\n"})
	if res["ok"] != true || res["is_error"] != false || res["untrusted"] != true || res["structured"].(map[string]any)["created"] != true {
		t.Fatalf("write: %v", res)
	}
	res = runTool("ws1", "read_file", map[string]any{"path": "src/main.go"})
	if res["structured"].(map[string]any)["text"] != "package main\n" {
		t.Fatalf("read: %v", res)
	}
	res = runTool("ws1", "search_text", map[string]any{"query": "main"})
	if hits := res["structured"].(map[string]any)["hits"].([]any); len(hits) != 1 {
		t.Fatalf("search: %v", res)
	}
	// A tool failure is ok:true with is_error:true.
	res = runTool("ws1", "read_file", map[string]any{"path": "missing.txt"})
	if res["ok"] != true || res["is_error"] != true {
		t.Fatalf("tool error: %v", res)
	}

	// The node's own checks, before anything reaches the toolkit.
	if err := os.Symlink(filepath.Join(root, "ws1"), filepath.Join(root, "wslink")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".staging"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		ws, tool string
		args     any
		code     string
	}{
		{"ws1", "exec", map[string]any{}, "invalid_argument"},
		{"", "list_files", map[string]any{}, "invalid_argument"},
		{"../ws1", "list_files", map[string]any{}, "invalid_argument"},
		{".staging", "list_files", map[string]any{}, "invalid_argument"},
		{"nope", "list_files", map[string]any{}, "not_found"},
		{"wslink", "list_files", map[string]any{}, "not_found"},
		{"ws1", "read_file", map[string]any{"path": "../etc/passwd"}, "invalid_argument"},
		{"ws1", "read_file", map[string]any{"path": "/etc/passwd"}, "invalid_argument"},
		{"ws1", "read_file", map[string]any{"path": "a\\b"}, "invalid_argument"},
		{"ws1", "read_file", map[string]any{"path": ""}, "invalid_argument"},
		{"ws1", "read_file", map[string]any{"path": 7}, "invalid_argument"},
		{"ws1", "write_file", map[string]any{"path": "src/.p2p-tmp-1", "text": "x"}, "invalid_argument"},
		{"ws1", "move_path", map[string]any{"from": "src/main.go", "to": "../x"}, "invalid_argument"},
		{"ws1", "list_files", "not an object", "invalid_argument"},
		{"ws1", "write_file", map[string]any{"path": "big", "text": strings.Repeat("x", maxToolArgBytes)}, "resource_exhausted"},
	} {
		body := map[string]any{"workspace_id": c.ws, "tool": c.tool, "arguments": c.args, "origin": "public"}
		seq++
		res := run(t, gw, n, "c"+strings.Repeat("y", seq), "workspace_tool", body)
		if res["ok"] != false || syncErrCode(res) != c.code {
			t.Fatalf("%s %s %v: %v", c.ws, c.tool, c.args, res)
		}
	}
	// "" is the workspace itself for listing tools.
	if res = runTool("ws1", "list_files", map[string]any{"path": ""}); res["ok"] != true {
		t.Fatalf("root listing: %v", res)
	}
	// A busy workspace (a copy or delta running) refuses the call.
	release, _ := lockWorkspace(n.Workspaces, "ws1")
	res = runTool("ws1", "list_files", map[string]any{})
	release()
	if syncErrCode(res) != "unavailable" {
		t.Fatalf("busy workspace: %v", res)
	}
	// The file the tools wrote is there; the link was never followed into anything else.
	if b, _ := os.ReadFile(filepath.Join(root, "ws1", "src", "main.go")); string(b) != "package main\n" {
		t.Fatalf("file on disk: %q", b)
	}
}

func TestWorkspaceToolReadOnlyAndPolicy(t *testing.T) {
	gw, n, root := setupTools(t, "", map[string]any{"read_only": true})
	desc := gw.Caps["workspace"].(map[string]any)["tools"].(map[string]any)
	if desc["read_only"] != true || len(desc["tools"].([]any)) != 9 {
		t.Fatalf("read-only capability: %v", desc)
	}
	if err := os.MkdirAll(filepath.Join(root, "ws1"), 0o700); err != nil {
		t.Fatal(err)
	}
	res := run(t, gw, n, "r1", "workspace_tool", toolBody("ws1", "write_file", map[string]any{"path": "a.txt", "text": "x"}))
	if syncErrCode(res) != "permission_denied" {
		t.Fatalf("write in read-only mode: %v", res)
	}
	if res = run(t, gw, n, "r2", "workspace_tool", toolBody("ws1", "list_files", map[string]any{})); res["ok"] != true {
		t.Fatalf("read in read-only mode: %v", res)
	}
	// The WORKSPACE policy gate applies (PRIVATE mode refuses public origins).
	gw2, n2, _ := setupTools(t, "PRIVATE", nil)
	if res = run(t, gw2, n2, "p1", "workspace_tool", toolBody("ws1", "list_files", map[string]any{})); syncErrCode(res) != "permission_denied" {
		t.Fatalf("policy: %v", res)
	}
	// A toolkit that is down is not advertised.
	n.Tools.setState("failed")
	if f := n.workspaceCaps()["features"].([]string); f[len(f)-1] == workspaceToolsFeature {
		t.Fatalf("advertised while down: %v", f)
	}
	n.Tools.setState("ready")
	// The command's deadline: at least 1 s, at most call_timeout_s.
	for _, c := range [][3]int{{30, 0, 30000}, {30, 50, 1000}, {30, 5000, 5000}, {30, 999999, 30000}, {2, -1, 2000}} {
		if got := toolTimeout(c[0], c[1]); got != time.Duration(c[2])*time.Millisecond {
			t.Fatalf("toolTimeout(%d, %d) = %v", c[0], c[1], got)
		}
	}
	// With the host off, the command is refused and nothing is advertised.
	gw3, n3, _ := setupSync(t, "")
	if _, ok := gw3.Caps["workspace"].(map[string]any)["tools"]; ok {
		t.Fatal("tools advertised with mcp_host off")
	}
	if res = run(t, gw3, n3, "o1", "workspace_tool", toolBody("ws1", "list_files", map[string]any{})); syncErrCode(res) != "unavailable" {
		t.Fatalf("host off: %v", res)
	}
}

// TestWorkspaceToolThenDelta: a file written by a tool in a project copy comes back in the
// copy's workspace_delta (slices F1 and D2b together).
func TestWorkspaceToolThenDelta(t *testing.T) {
	gw, n, _ := setupTools(t, "", nil)
	ws := "prj-" + strings.Repeat("cd", 16)
	a := serve(gw, "a.txt", "alpha\n")
	if res := run(t, gw, n, "m1", "workspace_materialize", materializeBody(ws, 1, a)); res["ok"] != true {
		t.Fatalf("copy: %v", res)
	}
	if res := run(t, gw, n, "w1", "workspace_tool", toolBody(ws, "write_file", map[string]any{"path": "notes/new.md", "text": "new\n", "create_parents": true})); res["ok"] != true || res["is_error"] != false {
		t.Fatalf("tool write: %v", res)
	}
	res := run(t, gw, n, "d1", "workspace_delta", deltaBody(ws, 1, a))
	ch := res["changes"].([]any)
	if res["ok"] != true || len(ch) != 1 || ch[0].(map[string]any)["path"] != "notes/new.md" {
		t.Fatalf("delta after a tool write: %v", res)
	}
}

func TestMCPHostConfig(t *testing.T) {
	base := `{"node_name":"n","gateway_url":"http://g","gateway_id":"g","gateway_public_key_hex":"` + strings.Repeat("a", 64) + `"`
	if c, err := ParseConfig([]byte(base + `}`)); err != nil || c.MCPHost.Enabled || c.MCPHost.CallTimeoutS != 30 || c.MCPHost.NetworkIsolation != "auto" {
		t.Fatalf("defaults: %+v %v", c.MCPHost, err)
	}
	// An absolute path on this OS ("/usr/bin/node" is not absolute on Windows, which needs a drive).
	nodePath, _ := json.Marshal(filepath.Join(t.TempDir(), "node"))
	if c, err := ParseConfig([]byte(base + `,"mcp_host":{"enabled":true,"node_path":` + string(nodePath) + `,"read_only":true}}`)); err != nil || !c.MCPHost.ReadOnly || c.MCPHost.MaxConcurrent != 4 {
		t.Fatalf("partial block keeps defaults: %+v %v", c.MCPHost, err)
	}
	for _, bad := range []string{
		`{"enabled":true}`, `{"enabled":true,"node_path":"node"}`, `{"call_timeout_s":0}`, `{"call_timeout_s":301}`,
		`{"max_concurrent":0}`, `{"max_concurrent":17}`, `{"max_output_bytes":1024}`, `{"max_output_bytes":9000000}`,
		`{"network_isolation":"maybe"}`,
	} {
		if _, err := ParseConfig([]byte(base + `,"mcp_host":` + bad + `}`)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
