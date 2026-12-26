// agent_runs_approvals_test.go tests approvals of write calls in agent runs (slice E2,
// agent_runs_approvals.go): the approve flow end to end, rejection, expiry, the arguments
// digest, who may see and decide, role and access changes while a call waits, cancel and
// deadline while waiting, and the store's single-decision rule.
//
// SECURITY: the hostile cases are a write that runs without an approve, an approve of other
// arguments than the ones shown, a decision by another key, a project member or an admin, a
// second or late decision, and a write after the key lost the editor role or the project.
package gateway

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pendingOf waits until the run has a pending approval and returns it.
func pendingOf(t *testing.T, ae *attachEnv, key, id string) map[string]any {
	t.Helper()
	var a map[string]any
	waitUntil(t, "a pending approval", func() bool {
		r := mustStatus(t, ae.call("GET", "/v1/agents/runs/"+id+"/approvals", key, nil), 200, "approvals")
		d, _ := r.json["data"].([]any)
		if len(d) == 1 {
			a = d[0].(map[string]any)
		}
		return a != nil
	})
	return a
}

func decide(ae *attachEnv, key, id string, body Map) resp {
	return ae.call("POST", "/v1/agents/runs/"+id+"/approvals", key, body)
}

// toolMessage returns the decoded content of the last tool message the model was sent.
func toolMessage(t *testing.T, body Map) map[string]any {
	t.Helper()
	msgs := body["messages"].([]any)
	last := msgs[len(msgs)-1].(map[string]any)
	var c map[string]any
	if last["role"] != "tool" || json.Unmarshal([]byte(last["content"].(string)), &c) != nil {
		t.Fatalf("last message: %v", last)
	}
	return c
}

func toolErrCode(c map[string]any) string {
	e, _ := c["error"].(map[string]any)
	s, _ := e["code"].(string)
	return s
}

func TestAgentRunApprovalFlow(t *testing.T) {
	ae := agentEnv(t, nil)
	f, tn := newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	outsider, _ := projectKey(t, ae.env)
	args := Map{"path": "b.txt", "text": "beta-FILE-TEXT-91c2"}
	m := newScript(f, callTools(toolCallOf("write_file", args)), func(b Map) []Map {
		if c := toolMessage(t, b); c["is_error"] != false || c["untrusted"] != true {
			t.Errorf("write result: %v", c)
		}
		return answer("written")
	})
	id := startRun(t, ae, owner, runBody(pid, "read_file", "write_file"))
	a := pendingOf(t, ae, owner, id)
	want, _ := json.Marshal(args)
	if a["tool"] != "write_file" || a["access"] != "write" || a["state"] != "pending" || a["step"] != float64(1) ||
		a["call"] != float64(1) || a["arguments_sha256"] != argsDigest(args) || a["run_id"] != id ||
		a["expires_at"].(float64)-a["created_at"].(float64) != 300 {
		t.Fatalf("approval: %v", a)
	}
	if got, _ := json.Marshal(a["arguments"]); string(got) != string(want) {
		t.Fatalf("arguments shown: %s", got)
	}
	// SECURITY: nothing reached the node before the decision.
	if tn.count() != 0 {
		t.Fatalf("node calls before the decision: %d", tn.count())
	}
	run := mustStatus(t, ae.call("GET", "/v1/agents/runs/"+id, owner, nil), 200, "run").json
	p, _ := run["pending_approval"].(map[string]any)
	if run["state"] != agentRunning || p["id"] != a["id"] || p["tool"] != "write_file" || run["approval_timeout_s"] != float64(300) {
		t.Fatalf("run while waiting: %v", run)
	}
	// The model was told that writes need approval.
	if note := m.body(0)["messages"].([]any)[0].(map[string]any)["content"].(string); !strings.HasSuffix(note, agentWriteNote) {
		t.Fatalf("system note: %q", note)
	}

	// SECURITY: only the run's own key sees and decides (CWE-639).
	apr := Map{"approval_id": a["id"], "decision": "approve", "arguments_sha256": a["arguments_sha256"]}
	for _, c := range []struct {
		name, key string
		status    int
	}{{"viewer", viewer, 404}, {"outsider", outsider, 404}, {"admin", adminKey, 403}} {
		if r := ae.call("GET", "/v1/agents/runs/"+id+"/approvals", c.key, nil); r.status != c.status {
			t.Fatalf("%s read approvals: %d %s", c.name, r.status, r.text)
		}
		if r := decide(ae, c.key, id, apr); r.status != c.status {
			t.Fatalf("%s decided: %d %s", c.name, r.status, r.text)
		}
	}
	// Bad requests are refused before anything is decided.
	bad := []struct {
		name   string
		body   Map
		status int
		code   string
	}{
		{"unknown field", Map{"approval_id": a["id"], "decision": "approve", "arguments_sha256": a["arguments_sha256"], "x": 1}, 400, "invalid_request"},
		{"no digest", Map{"approval_id": a["id"], "decision": "approve"}, 400, "invalid_request"},
		{"malformed digest", Map{"approval_id": a["id"], "decision": "approve", "arguments_sha256": "ABC"}, 400, "invalid_request"},
		{"other digest", Map{"approval_id": a["id"], "decision": "approve", "arguments_sha256": argsDigest(Map{"path": "c.txt"})}, 409, "arguments_mismatch"},
		{"bad decision", Map{"approval_id": a["id"], "decision": "yes"}, 400, "invalid_request"},
		{"malformed id", Map{"approval_id": "apr_x", "decision": "reject"}, 400, "invalid_request"},
		{"other id", Map{"approval_id": "apr_" + randHex(16), "decision": "approve", "arguments_sha256": a["arguments_sha256"]}, 409, "approval_not_pending"},
	}
	for _, c := range bad {
		if r := decide(ae, owner, id, c.body); r.status != c.status || errCode(r) != c.code {
			t.Fatalf("%s: %d %s", c.name, r.status, r.text)
		}
	}
	mustStatus(t, ae.call("POST", "/v1/agents/runs/"+id+"/approvals", owner, "not an object"), 400, "body not an object")
	if tn.count() != 0 {
		t.Fatalf("a refused decision ran the call: %d", tn.count())
	}
	r := mustStatus(t, decide(ae, owner, id, apr), 200, "approve")
	if r.json["state"] != approvalApproved || r.json["arguments"] != nil || r.json["id"] != a["id"] {
		t.Fatalf("decision answer: %v", r.json)
	}
	if r := decide(ae, owner, id, apr); r.status != 409 || errCode(r) != "approval_not_pending" {
		t.Fatalf("second decision: %d %s", r.status, r.text)
	}
	run = waitRun(t, ae, owner, id)
	if run["state"] != agentCompleted || run["result"] != "written" || run["pending_approval"] != nil || run["tool_calls"] != float64(1) {
		t.Fatalf("run: %v", run)
	}
	if tn.count() != 1 || tn.last()["tool"] != "write_file" {
		t.Fatalf("node calls: %d", tn.count())
	}
	if got, _ := json.Marshal(tn.last()["arguments"]); string(got) != string(want) {
		t.Fatalf("node got other arguments: %s", got)
	}
	evs := openEvents(t, ae, owner, id, "").all(t)
	if got := eventTypes(evs); !strings.Contains(got, "tool.proposed,tool.approval_required,tool.started,tool.completed") {
		t.Fatalf("events: %s", got)
	}
	for _, ev := range evs {
		pl, _ := ev.data["payload"].(map[string]any)
		switch ev.typ {
		case "tool.approval_required":
			if pl["approval_id"] != a["id"] || pl["tool"] != "write_file" || pl["expires_at"] != a["expires_at"] {
				t.Fatalf("approval event: %v", pl)
			}
		case "tool.started":
			if pl["approval"] != approvalApproved {
				t.Fatalf("started event: %v", pl)
			}
		}
	}
	tools := mustStatus(t, ae.call("GET", "/v1/agents/runs/"+id+"/tools", owner, nil), 200, "tools").json
	for _, x := range tools["policy"].([]any) {
		pol := x.(map[string]any)
		if (pol["name"] == "write_file") != (pol["approval"] == "required") || (pol["name"] == "write_file") != (pol["access"] == "write") {
			t.Fatalf("policy: %v", pol)
		}
	}
	call := tools["calls"].([]any)[0].(map[string]any)
	if call["state"] != "completed" || call["approval"] != approvalApproved || call["approval_id"] != a["id"] || call["access"] != "write" {
		t.Fatalf("call: %v", call)
	}
	// SECURITY: the arguments (file text) never reach the run's files (CWE-532).
	dir := filepath.Join(ae.gw.Cfg.WorkspaceDir, "agent-runs")
	for _, name := range []string{id + ".json", id + ".events"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || strings.Contains(string(b), "FILE-TEXT-91c2") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// After the run, nothing is pending.
	if d := mustStatus(t, ae.call("GET", "/v1/agents/runs/"+id+"/approvals", owner, nil), 200, "approvals").json["data"].([]any); len(d) != 0 {
		t.Fatalf("approvals after the run: %v", d)
	}
}

func TestAgentRunApprovalRejectAndExpire(t *testing.T) {
	t.Run("reject", func(t *testing.T) {
		ae := agentEnv(t, nil)
		f, tn := newToolNode(t, ae, toolCaps(false))
		owner, _, pid := copiedProject(t, ae)
		var told map[string]any
		newScript(f, callTools(toolCallOf("delete_path", Map{"path": "a.txt"})), func(b Map) []Map {
			told = toolMessage(t, b)
			return answer("ok")
		})
		id := startRun(t, ae, owner, runBody(pid, "delete_path"))
		a := pendingOf(t, ae, owner, id)
		r := mustStatus(t, decide(ae, owner, id, Map{"approval_id": a["id"], "decision": "reject"}), 200, "reject")
		if r.json["state"] != approvalRejected {
			t.Fatalf("reject answer: %v", r.json)
		}
		run := waitRun(t, ae, owner, id)
		if run["state"] != agentCompleted || tn.count() != 0 || toolErrCode(told) != "approval_rejected" || told["untrusted"] != true {
			t.Fatalf("run %v, node calls %d, told %v", run, tn.count(), told)
		}
		calls := mustStatus(t, ae.call("GET", "/v1/agents/runs/"+id+"/tools", owner, nil), 200, "tools").json["calls"].([]any)
		if c := calls[0].(map[string]any); c["state"] != "failed" || c["code"] != "approval_rejected" {
			t.Fatalf("call: %v", c)
		}
	})
	t.Run("expire", func(t *testing.T) {
		setVar(t, &agentMinApprovalTimeout, time.Second)
		ae := agentEnv(t, nil)
		f, tn := newToolNode(t, ae, toolCaps(false))
		owner, _, pid := copiedProject(t, ae)
		var told map[string]any
		newScript(f, callTools(toolCallOf("make_directory", Map{"path": "d"})), func(b Map) []Map {
			told = toolMessage(t, b)
			return answer("ok")
		})
		b := runBody(pid, "make_directory")
		b["approval_timeout_s"] = 1
		id := startRun(t, ae, owner, b)
		a := pendingOf(t, ae, owner, id)
		run := waitRun(t, ae, owner, id)
		if run["state"] != agentCompleted || tn.count() != 0 || toolErrCode(told) != "approval_timeout" {
			t.Fatalf("run %v, node calls %d, told %v", run, tn.count(), told)
		}
		// A late decision is refused.
		if r := decide(ae, owner, id, Map{"approval_id": a["id"], "decision": "approve", "arguments_sha256": a["arguments_sha256"]}); r.status != 409 {
			t.Fatalf("late approve: %d %s", r.status, r.text)
		}
	})
	t.Run("invalid arguments never wait", func(t *testing.T) {
		ae := agentEnv(t, nil)
		f, tn := newToolNode(t, ae, toolCaps(false))
		owner, _, pid := copiedProject(t, ae)
		var told map[string]any
		newScript(f, callTools(toolCallOf("move_path", Map{"from": "a.txt", "to": "../x"})), func(b Map) []Map {
			told = toolMessage(t, b)
			return answer("ok")
		})
		id := startRun(t, ae, owner, runBody(pid, "move_path"))
		run := waitRun(t, ae, owner, id)
		evs := eventTypes(openEvents(t, ae, owner, id, "").all(t))
		if run["state"] != agentCompleted || tn.count() != 0 || toolErrCode(told) != "invalid_arguments" || strings.Contains(evs, "approval") {
			t.Fatalf("run %v, node calls %d, told %v, events %s", run, tn.count(), told, evs)
		}
	})
}

func TestAgentRunApprovalAccessChanges(t *testing.T) {
	// editorRun makes a project member with the editor role and starts a write run as it.
	editorRun := func(t *testing.T, ae *attachEnv, owner, pid string, steps ...func(Map) []Map) (editor, editorID, id string) {
		editor, editorID = projectKey(t, ae.env)
		mustStatus(t, ae.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{editorID: "editor"}}), 200, "editor")
		return editor, editorID, startRun(t, ae, editor, runBody(pid, "write_file"))
	}
	write := callTools(toolCallOf("write_file", Map{"path": "b.txt", "text": "b"}))
	t.Run("downgraded while waiting", func(t *testing.T) {
		ae := agentEnv(t, nil)
		f, tn := newToolNode(t, ae, toolCaps(false))
		owner, _, pid := copiedProject(t, ae)
		var told map[string]any
		newScript(f, write, func(b Map) []Map { told = toolMessage(t, b); return answer("ok") })
		editor, editorID, id := editorRun(t, ae, owner, pid)
		a := pendingOf(t, ae, editor, id)
		mustStatus(t, ae.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{editorID: "viewer"}}), 200, "downgrade")
		mustStatus(t, decide(ae, editor, id, Map{"approval_id": a["id"], "decision": "approve", "arguments_sha256": a["arguments_sha256"]}), 200, "approve")
		run := waitRun(t, ae, editor, id)
		// SECURITY: the approved call did not run, because the role is checked again (CWE-613).
		if run["state"] != agentCompleted || tn.count() != 0 || toolErrCode(told) != "forbidden_role" {
			t.Fatalf("run %v, node calls %d, told %v", run, tn.count(), told)
		}
	})
	t.Run("downgraded before the proposal", func(t *testing.T) {
		ae := agentEnv(t, nil)
		f, tn := newToolNode(t, ae, toolCaps(false))
		owner, _, pid := copiedProject(t, ae)
		release := make(chan struct{})
		var told map[string]any
		newScript(f, held(release, write), func(b Map) []Map { told = toolMessage(t, b); return answer("ok") })
		editor, editorID, id := editorRun(t, ae, owner, pid)
		waitUntil(t, "the model call", func() bool {
			return mustStatus(t, ae.call("GET", "/v1/agents/runs/"+id, editor, nil), 200, "run").json["state"] == agentRunning
		})
		mustStatus(t, ae.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{editorID: "viewer"}}), 200, "downgrade")
		close(release)
		run := waitRun(t, ae, editor, id)
		evs := eventTypes(openEvents(t, ae, editor, id, "").all(t))
		if run["state"] != agentCompleted || tn.count() != 0 || toolErrCode(told) != "forbidden_role" || strings.Contains(evs, "approval") {
			t.Fatalf("run %v, node calls %d, told %v, events %s", run, tn.count(), told, evs)
		}
	})
	t.Run("removed while waiting", func(t *testing.T) {
		ae := agentEnv(t, nil)
		f, tn := newToolNode(t, ae, toolCaps(false))
		owner, _, pid := copiedProject(t, ae)
		newScript(f, write)
		editor, editorID, id := editorRun(t, ae, owner, pid)
		a := pendingOf(t, ae, editor, id)
		mustStatus(t, ae.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{editorID: nil}}), 200, "remove")
		mustStatus(t, decide(ae, editor, id, Map{"approval_id": a["id"], "decision": "approve", "arguments_sha256": a["arguments_sha256"]}), 200, "approve")
		run := waitRun(t, ae, editor, id)
		if run["state"] != agentFailed || runErr(run) != "access_revoked" || tn.count() != 0 {
			t.Fatalf("run %v, node calls %d", run, tn.count())
		}
	})
}

func TestAgentRunApprovalRateLimit(t *testing.T) {
	ae := agentEnv(t, nil)
	f, _ := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	r := mustStatus(t, ae.call("POST", "/v1/admin/keys", adminKey, Map{"name": "slow", "rps": 1}), 201, "slow key")
	slow, slowID := r.json["key"].(string), r.json["id"].(string)
	mustStatus(t, ae.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{slowID: "editor"}}), 200, "member")
	newScript(f, callTools(toolCallOf("write_file", Map{"path": "b.txt", "text": "b"})))
	id := startRun(t, ae, slow, runBody(pid, "write_file"))
	pendingOf(t, ae, slow, id) // reads are not rate limited
	// SECURITY: deciding counts like other writes (OWASP API4): the start, the step and the call
	// emptied the bucket, so a decision now is refused before its body is read.
	if r := decide(ae, slow, id, Map{"x": 1}); r.status != 429 || errCode(r) != "rate_limit_exceeded" {
		t.Fatalf("decision over the rate limit: %d %s", r.status, r.text)
	}
}

func TestAgentRunApprovalCancelAndDeadline(t *testing.T) {
	t.Run("cancel", func(t *testing.T) {
		ae := agentEnv(t, nil)
		f, tn := newToolNode(t, ae, toolCaps(false))
		owner, _, pid := copiedProject(t, ae)
		newScript(f, callTools(toolCallOf("write_file", Map{"path": "b.txt", "text": "b"})))
		id := startRun(t, ae, owner, runBody(pid, "write_file"))
		a := pendingOf(t, ae, owner, id)
		start := time.Now()
		r := mustStatus(t, ae.call("POST", "/v1/agents/runs/"+id+"/cancel", owner, nil), 202, "cancel")
		if r.json["state"] != agentCancelled || r.json["pending_approval"] != nil || time.Since(start) > 2*time.Second {
			t.Fatalf("cancel: %v", r.json)
		}
		if r := decide(ae, owner, id, Map{"approval_id": a["id"], "decision": "approve", "arguments_sha256": a["arguments_sha256"]}); r.status != 409 {
			t.Fatalf("approve after cancel: %d %s", r.status, r.text)
		}
		if tn.count() != 0 {
			t.Fatalf("node calls: %d", tn.count())
		}
		// The record on disk no longer names a pending approval.
		b, err := os.ReadFile(filepath.Join(ae.gw.Cfg.WorkspaceDir, "agent-runs", id+".json"))
		if err != nil || strings.Contains(string(b), "pending_approval") {
			t.Fatalf("record: %s %v", b, err)
		}
	})
	t.Run("deadline", func(t *testing.T) {
		setVar(t, &agentMinTimeout, time.Second)
		ae := agentEnv(t, nil)
		f, _ := newToolNode(t, ae, toolCaps(false))
		owner, _, pid := copiedProject(t, ae)
		newScript(f, callTools(toolCallOf("write_file", Map{"path": "b.txt", "text": "b"})))
		b := runBody(pid, "write_file")
		b["timeout_s"] = 1
		id := startRun(t, ae, owner, b)
		run := waitRun(t, ae, owner, id)
		if run["state"] != agentFailed || runErr(run) != "deadline_exceeded" {
			t.Fatalf("run: %v", run)
		}
	})
	t.Run("gateway stops", func(t *testing.T) {
		ae := agentEnv(t, nil)
		f, _ := newToolNode(t, ae, toolCaps(false))
		owner, _, pid := copiedProject(t, ae)
		newScript(f, callTools(toolCallOf("write_file", Map{"path": "b.txt", "text": "b"})))
		id := startRun(t, ae, owner, runBody(pid, "write_file"))
		pendingOf(t, ae, owner, id)
		done := make(chan struct{})
		go func() { ae.gw.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Close waited on a pending approval")
		}
		got, _ := ae.gw.agents.get(&APIKey{Role: "admin"}, id)
		if got == nil || got.State != agentFailed || got.Error != "gateway_stopping" {
			t.Fatalf("run after Close: %+v", got)
		}
	})
}

func TestAgentRunApprovalStore(t *testing.T) {
	s, err := newAgentStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }
	r := &agentRun{ID: "run_" + randHex(16), KeyID: "k1", State: agentQueued, CreatedAt: now.Unix()}
	if err := s.create(r, func(error) {}, Map{}); err != nil {
		t.Fatal(err)
	}
	defer func() { s.finish(r.ID, agentCompleted, "", nil); s.done() }()
	args := Map{"text": "x", "path": "a"}
	a := &agentApproval{ID: "apr_" + randHex(16), Step: 1, Call: 1, Tool: "write_file", Args: args, ArgsSHA: argsDigest(args),
		Created: now, Expires: now.Add(time.Minute), decided: make(chan string, 1)}
	if !s.requestApproval(r.ID, a, Map{}) {
		t.Fatal("request on an active run refused")
	}
	if s.requestApproval("run_"+randHex(16), a, Map{}) {
		t.Fatal("request on an unknown run accepted")
	}
	// The digest does not depend on the order the map was built in.
	if argsDigest(Map{"path": "a", "text": "x"}) != a.ArgsSHA {
		t.Fatal("digest depends on key order")
	}
	if _, err := s.decide(r.ID, "apr_"+randHex(16), approvalApproved, a.ArgsSHA); err != errApprovalNotPending {
		t.Fatalf("other id: %v", err)
	}
	if _, err := s.decide(r.ID, a.ID, approvalApproved, argsDigest(Map{})); err != errApprovalMismatch {
		t.Fatalf("other digest: %v", err)
	}
	// SECURITY: past its expiry an approval cannot be decided, even before the executor's timer.
	now = now.Add(time.Minute)
	if _, err := s.decide(r.ID, a.ID, approvalRejected, ""); err != errApprovalNotPending {
		t.Fatalf("expired: %v", err)
	}
	now = now.Add(-time.Second)
	if _, err := s.decide(r.ID, a.ID, approvalApproved, a.ArgsSHA); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if _, err := s.decide(r.ID, a.ID, approvalRejected, ""); err != errApprovalNotPending {
		t.Fatalf("second decision: %v", err)
	}
	if s.pendingApproval(r.ID) != nil {
		t.Fatal("a decided approval is still pending")
	}
	// A decision that won the race against the timer is the one that counts.
	if d := s.closeApproval(r.ID, a, approvalExpired); d != approvalApproved {
		t.Fatalf("close after approve: %s", d)
	}
	select {
	case d := <-a.decided:
		if d != approvalApproved {
			t.Fatalf("sent: %s", d)
		}
	default:
		t.Fatal("decision not sent")
	}
	got, _ := s.get(&APIKey{ID: "k1"}, r.ID)
	if got.Pending != nil || got.view(true)["pending_approval"] != nil {
		t.Fatalf("pending after close: %+v", got.Pending)
	}
	// SECURITY: a closed approval's arguments (file text) are no longer held by the run.
	s.mu.Lock()
	held := s.live[r.ID].approval
	s.mu.Unlock()
	if held != nil {
		t.Fatal("the run still holds the closed approval")
	}
	// Without a decision, close records the fallback.
	b := &agentApproval{ID: "apr_" + randHex(16), Args: Map{}, Created: now, Expires: now.Add(time.Minute), decided: make(chan string, 1)}
	s.requestApproval(r.ID, b, Map{})
	if p := s.pendingApproval(r.ID); p == nil || p.ID != b.ID || p.decided != nil {
		t.Fatalf("pending copy: %+v", p)
	}
	if d := s.closeApproval(r.ID, b, approvalCancelled); d != approvalCancelled {
		t.Fatalf("close without decision: %s", d)
	}
	if _, err := s.decide(r.ID, b.ID, approvalRejected, ""); err != errApprovalNotPending {
		t.Fatalf("decide after close: %v", err)
	}
}
