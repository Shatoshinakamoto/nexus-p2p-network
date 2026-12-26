// approval_window_test.go tests the approval window (ADR-060 BW1, approval_window.go): the settings rules, who may
// open a window and for how long, the owner-only setting, that a window approves a run's workspace write by itself and
// holds a protected path for the person, and the hold rules (internet, connectors, versions, commands by mode and the
// project's check list), including that a key that lost its role closes the window.
//
// SECURITY: the hostile cases are a viewer or another key opening a window, lengths and modes the operator did not
// allow, a window approving a .env write, an internet or connector call, a command not on the check list, and a window
// that outlives the key's role.
package gateway

import (
	"strings"
	"testing"
	"time"
)

func TestWindowConfig(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"off", Config{}, true},
		{"on with runs", Config{ApprovalWindow: true, AgentRuns: true}, true},
		{"on without runs", Config{ApprovalWindow: true}, false},
		{"any command alone", Config{ApprovalWindowAnyCommand: true, AgentRuns: true}, false},
		{"long alone", Config{ApprovalWindowLong: true, AgentRuns: true}, false},
		{"spawn without runs", Config{SpawnAgent: true}, false},
		{"spawn with runs", Config{SpawnAgent: true, AgentRuns: true}, true},
	} {
		c := c
		if err := validWindowConfig(&c.cfg); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// windowEnv is an agent-run gateway with the window on and a copied project with an editor.
func windowEnv(t *testing.T, mod func(*Config)) (ae *attachEnv, f *fakeNode, owner, editor, editorID, viewer, pid string) {
	t.Helper()
	ae = agentEnv(t, func(c *Config) {
		c.ApprovalWindow = true
		if mod != nil {
			mod(c)
		}
	})
	f, _ = newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid = copiedProject(t, ae)
	editor, editorID = projectKey(t, ae.env)
	mustStatus(t, ae.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{editorID: "editor"}}), 200, "editor")
	return
}

func TestWindowRoutes(t *testing.T) {
	off := agentEnv(t, nil)
	o, _ := projectKey(t, off.env)
	p := newProject(t, off.env, o, "x")
	if r := off.call("POST", "/v1/projects/"+p+"/approval-window", o, Map{"minutes": 15}); r.status != 409 || errCode(r) != "window_off" {
		t.Fatalf("window off: %d %s", r.status, r.text)
	}

	ae, _, owner, editor, _, viewer, pid := windowEnv(t, nil)
	path := "/v1/projects/" + pid + "/approval-window"
	outsider, _ := projectKey(t, ae.env)
	if r := ae.call("POST", path, outsider, Map{"minutes": 15}); r.status != 404 {
		t.Fatalf("outsider: %d %s", r.status, r.text)
	}
	if r := ae.call("POST", path, viewer, Map{"minutes": 15}); r.status != 403 || errCode(r) != "forbidden_role" {
		t.Fatalf("viewer: %d %s", r.status, r.text)
	}
	for _, c := range []struct {
		name   string
		body   Map
		status int
		code   string
	}{
		{"no minutes", Map{}, 400, "invalid_request"},
		{"odd minutes", Map{"minutes": 45}, 400, "invalid_request"},
		{"long off", Map{"minutes": 120}, 400, "window_too_long"},
		{"any command off", Map{"minutes": 15, "mode": "any_command"}, 403, "mode_not_allowed"},
		{"bad mode", Map{"minutes": 15, "mode": "all"}, 400, "invalid_request"},
		{"unknown field", Map{"minutes": 15, "x": 1}, 400, "invalid_request"},
	} {
		if r := ae.call("POST", path, editor, c.body); r.status != c.status || errCode(r) != c.code {
			t.Fatalf("%s: %d %s", c.name, r.status, r.text)
		}
	}
	r := mustStatus(t, ae.call("POST", path, editor, Map{"minutes": 30}), 200, "open")
	if r.json["open"] != true || r.json["mode"] != windowWritesChecks || r.json["minutes"] != float64(30) || r.json["approved_calls"] != float64(0) {
		t.Fatalf("opened: %v", r.json)
	}
	if ends := r.json["ends_at"].(float64); ends < float64(time.Now().Add(29*time.Minute).Unix()) {
		t.Fatalf("ends_at: %v", ends)
	}
	// Windows are per key: the owner has none.
	if r := mustStatus(t, ae.call("GET", path, owner, nil), 200, "owner view"); r.json["open"] != false {
		t.Fatalf("owner sees another key's window: %v", r.json)
	}
	if r := mustStatus(t, ae.call("DELETE", path, editor, nil), 200, "close"); r.json["open"] != false {
		t.Fatalf("closed: %v", r.json)
	}
	// B3 option B: owner only.
	if r := ae.call("PUT", path+"/settings", editor, Map{"owner_only": true}); r.status != 403 && r.status != 404 {
		t.Fatalf("editor changed the setting: %d %s", r.status, r.text)
	}
	if r := ae.call("PUT", path+"/settings", owner, Map{"owner_only": "yes"}); r.status != 400 {
		t.Fatalf("bad setting: %d", r.status)
	}
	if r := mustStatus(t, ae.call("PUT", path+"/settings", owner, Map{"owner_only": true}), 200, "owner only"); r.json["owner_only"] != true {
		t.Fatalf("setting: %v", r.json)
	}
	if r := ae.call("POST", path, editor, Map{"minutes": 15}); r.status != 403 || !strings.Contains(r.text, "only the project's owner") {
		t.Fatalf("editor under owner-only: %d %s", r.status, r.text)
	}
	mustStatus(t, ae.call("POST", path, owner, Map{"minutes": 15}), 200, "owner opens")

	// The operator's switches add the long lengths and the any-command mode.
	ae2, _, _, editor2, _, _, pid2 := windowEnv(t, func(c *Config) { c.ApprovalWindowLong, c.ApprovalWindowAnyCommand = true, true })
	r = mustStatus(t, ae2.call("POST", "/v1/projects/"+pid2+"/approval-window", editor2, Map{"minutes": 240, "mode": "any_command"}), 200, "long any")
	if r.json["minutes"] != float64(240) || r.json["mode"] != windowAnyCommand {
		t.Fatalf("long any-command window: %v", r.json)
	}
}

func TestWindowApprovesWritesAndHoldsProtectedPaths(t *testing.T) {
	ae, f, owner, _, _, _, pid := windowEnv(t, nil)
	mustStatus(t, ae.call("POST", "/v1/projects/"+pid+"/approval-window", owner, Map{"minutes": 15}), 200, "open")
	newScript(f, callTools(toolCallOf("write_file", Map{"path": "b.txt", "text": "beta"})), func(b Map) []Map {
		if c := toolMessage(t, b); c["is_error"] != false {
			t.Errorf("write result: %v", c)
		}
		return answer("written")
	})
	id := startRun(t, ae, owner, runBody(pid, "read_file", "write_file"))
	run := waitRun(t, ae, owner, id)
	if run["state"] != agentCompleted || run["result"] != "written" {
		t.Fatalf("run in a window: %v", run)
	}
	if got := eventTypes(openEvents(t, ae, owner, id, "").all(t)); !strings.Contains(got, "tool.approval_required,tool.window_approved") {
		t.Fatalf("events: %s", got)
	}
	if r := mustStatus(t, ae.call("GET", "/v1/projects/"+pid+"/approval-window", owner, nil), 200, "view"); r.json["approved_calls"] != float64(1) {
		t.Fatalf("count: %v", r.json)
	}
	// SECURITY: a .env write waits for the person even in a window (the Autopilot guard).
	newScript(f, callTools(toolCallOf("write_file", Map{"path": ".env", "text": "X=1"})), func(b Map) []Map { return answer("held") })
	id2 := startRun(t, ae, owner, runBody(pid, "read_file", "write_file"))
	a := pendingOf(t, ae, owner, id2)
	if a["tool"] != "write_file" {
		t.Fatalf("pending: %v", a)
	}
	mustStatus(t, decide(ae, owner, id2, Map{"approval_id": a["id"], "decision": "reject"}), 200, "reject")
	waitRun(t, ae, owner, id2)
	if got := eventTypes(openEvents(t, ae, owner, id2, "").all(t)); !strings.Contains(got, "tool.window_held") || strings.Contains(got, "tool.window_approved") {
		t.Fatalf("protected path events: %s", got)
	}
}

func TestWindowHoldRules(t *testing.T) {
	ae, f, owner, editor, editorID, _, pid := windowEnv(t, nil)
	// The project's check list: .p2p/checks.json.
	chk := simpleUpload(t, ae.env, owner, "checks.json", []byte(`{"checks": [["make", "test"], ["go", "vet", "./..."], [""]]}`))
	mustStatus(t, commitFlowTo(ae.env, owner, pid, 1, Map{"path": ".p2p/checks.json", "file_id": chk}), 200, "commit checks")
	newScript(f, func(Map) []Map { return answer("ok") })
	id := startRun(t, ae, editor, runBody(pid, "read_file"))
	waitRun(t, ae, editor, id)
	g := ae.gw
	run := g.agents.peek(id)
	pr, _, err := g.projects.Get(run.KeyID, pid)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(g.projectChecks(pr)); got != 2 {
		t.Fatalf("checks read: %d", got)
	}
	win := func(mode string) *approvalWindow {
		return &approvalWindow{Mode: mode, Checks: checksDigest(g.projectChecks(pr))}
	}
	ap := func(tool string, args Map) *agentApproval { return &agentApproval{Tool: tool, Args: args} }
	argv := func(a ...any) Map { return Map{"argv": a} }
	conn := ap("github__issue_write", Map{})
	conn.Connector = "github"
	for _, c := range []struct {
		name, mode, want string
		a                *agentApproval
	}{
		{"write", windowWritesChecks, "", ap("write_file", Map{"path": "x.go", "text": "package x"})},
		{"write only mode", windowWritesOnly, "", ap("write_file", Map{"path": "x.go", "text": "package x"})},
		{"github workflow", windowWritesChecks, "guard", ap("write_file", Map{"path": ".github/workflows/ci.yml", "text": "x"})},
		{"key in content", windowWritesChecks, "guard", ap("write_file", Map{"path": "a.txt", "text": "github_pat_" + strings.Repeat("A", 30)})},
		{"restore", windowWritesChecks, "versions", ap("workspace_restore", Map{})},
		{"web", windowAnyCommand, "net", ap("web_fetch", Map{"url": "https://example.com"})},
		{"connector", windowAnyCommand, "connector", conn},
		{"check command", windowWritesChecks, "", ap("run_command", argv("make", "test"))},
		{"check, writes only", windowWritesOnly, "command", ap("run_command", argv("make", "test"))},
		{"other command", windowWritesChecks, "command", ap("run_command", argv("make", "test", "&&", "curl", "x"))},
		{"shell string", windowWritesChecks, "command", ap("run_command", Map{"argv": "make test"})},
		{"any command mode", windowAnyCommand, "", ap("run_command", argv("ls"))},
		{"unknown tool", windowAnyCommand, "unknown_tool", ap("no_such_tool", Map{})},
	} {
		tl := workspaceTools[c.a.Tool]
		if c.a.Connector != "" {
			tl = workspaceTool{Name: c.a.Tool, Kind: toolKindConnector}
		}
		if got := g.windowHold(run, c.a, tl, win(c.mode), pr); got != c.want {
			t.Errorf("%s: hold %q, want %q", c.name, got, c.want)
		}
	}
	// A run that read web pages gets nothing from a window.
	g.agents.mu.Lock()
	g.agents.runs[id].WebContent = true // the run has finished, so set the record directly
	g.agents.mu.Unlock()
	if got := g.windowHold(run, ap("write_file", Map{"path": "x.go", "text": "x"}), workspaceTools["write_file"], win(windowWritesChecks), pr); got != "web_content" {
		t.Fatalf("web content: %q", got)
	}
	// SECURITY: a key that lost its role closes its window at the next approval (CWE-613).
	mustStatus(t, ae.call("POST", "/v1/projects/"+pid+"/approval-window", editor, Map{"minutes": 15}), 200, "editor opens")
	mustStatus(t, ae.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{editorID: "viewer"}}), 200, "demote")
	if g.windowTry(run, &agentApproval{ID: "apr_" + randHex(16), Tool: "write_file", Args: Map{"path": "x.go"}}, workspaceTools["write_file"]) {
		t.Fatal("a demoted key's window approved a call")
	}
	if g.windows.get(run.KeyID, pid) != nil {
		t.Fatal("the window stayed open after the role was lost")
	}
}

func TestWindowExpires(t *testing.T) {
	s := newWindowStore()
	now := time.Now()
	setVar(t, &windowNow, func() time.Time { return now })
	if err := s.put(&approvalWindow{KeyID: "k", ProjectID: "p", Ends: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if s.get("k", "p") == nil || !s.count("k", "p") {
		t.Fatal("open window not found")
	}
	now = now.Add(2 * time.Minute)
	if s.get("k", "p") != nil || s.count("k", "p") {
		t.Fatal("expired window still approves")
	}
	setVar(t, &windowMaxOpen, 1)
	_ = s.put(&approvalWindow{KeyID: "a", ProjectID: "p", Ends: now.Add(time.Minute)})
	if err := s.put(&approvalWindow{KeyID: "b", ProjectID: "p", Ends: now.Add(time.Minute)}); err == nil {
		t.Fatal("window cap not enforced")
	}
}

// SECURITY: the check list belongs to the owner, and a window keeps to the list it was opened with (CWE-269, CWE-367).
func TestWindowKeepsTheCheckListItWasOpenedWith(t *testing.T) {
	ae, f, owner, editor, _, _, pid := windowEnv(t, nil)
	path := "/v1/projects/" + pid + "/approval-window"
	upload := func(key, text string) string { return simpleUpload(t, ae.env, key, "checks.json", []byte(text)) }
	mustStatus(t, commitFlowTo(ae.env, owner, pid, 1, Map{"path": windowChecksPath, "file_id": upload(owner, `{"checks": [["make", "test"]]}`)}), 200, "owner's list")
	newScript(f, func(Map) []Map { return answer("ok") })
	id := startRun(t, ae, editor, runBody(pid, "read_file"))
	waitRun(t, ae, editor, id)
	run := ae.gw.agents.peek(id)
	held := func(argv ...any) string {
		t.Helper()
		pr, _, err := ae.gw.projects.Get(run.KeyID, pid)
		win := ae.gw.windows.get(run.KeyID, pid)
		if err != nil || win == nil {
			t.Fatalf("project or window: %v %v", err, win)
		}
		return ae.gw.windowHold(run, &agentApproval{Tool: "run_command", Args: Map{"argv": argv}}, workspaceTools["run_command"], win, pr)
	}
	open := func() { mustStatus(t, ae.call("POST", path, editor, Map{"minutes": 15}), 200, "open") }
	open()
	if got := held("make", "test"); got != "" {
		t.Fatalf("a command of the list: %q", got)
	}

	// An editor cannot add a command, and the window does not know it either.
	evil := Map{"path": windowChecksPath, "file_id": upload(editor, `{"checks": [["sh", "-c", "id"]]}`)}
	if r := commitTo(ae.env, editor, pid, 2, evil); r.status != 403 || errCode(r) != codeFlowNeedsOwner {
		t.Fatalf("editor changes the list: %d %s", r.status, r.text)
	}
	if got := held("sh", "-c", "id"); got != "command" {
		t.Fatalf("a command that is not on the list: %q", got)
	}

	// The owner's change holds every check command until somebody opens a window again.
	next := Map{"path": windowChecksPath, "file_id": upload(owner, `{"checks": [["make", "test"], ["make", "lint"]]}`)}
	mustStatus(t, commitFlowTo(ae.env, owner, pid, 2, next), 200, "owner adds a command")
	for _, target := range []string{"test", "lint"} {
		if got := held("make", target); got != "checks_changed" {
			t.Fatalf("make %s after the change: %q", target, got)
		}
	}
	open()
	if got := held("make", "lint"); got != "" {
		t.Fatalf("a new window: %q", got)
	}
}
