// run_tree_test.go tests run trees (ADR-060 BW2, run_tree.go): parent_run links only to the same key's runs, the
// ?parent= list, tree cancel, and the opt-in spawn_agent tool (off by default, a helper run under its parent with a
// subset of the tools and no spawn_agent of its own, its steps charged to the parent, and no helper when no steps are
// left).
//
// SECURITY: the hostile cases are linking to another key's run, stopping another key's tree, spawn_agent while the
// operator has it off, and a helper that gets more than its parent has left.
package gateway

import (
	"strings"
	"testing"
)

func TestRunTreeParentLinks(t *testing.T) {
	ae := agentEnv(t, nil)
	f, _ := newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	newScript(f, func(Map) []Map { return answer("first") })
	parent := startRun(t, ae, owner, runBody(pid, "read_file"))
	waitRun(t, ae, owner, parent)

	// SECURITY: another key's run looks unknown (CWE-639).
	b := runBody(pid, "read_file")
	b["parent_run"] = parent
	if r := ae.call("POST", "/v1/agents/runs", viewer, b); r.status != 404 {
		t.Fatalf("viewer linked to the owner's run: %d %s", r.status, r.text)
	}
	b["parent_run"] = "run_x"
	if r := ae.call("POST", "/v1/agents/runs", owner, b); r.status != 400 {
		t.Fatalf("bad parent_run: %d", r.status)
	}
	// A child that waits for an approval, so it is still running when the tree is stopped.
	newScript(f, callTools(toolCallOf("write_file", Map{"path": "c.txt", "text": "x"})))
	b = runBody(pid, "read_file", "write_file")
	b["parent_run"] = parent
	child := startRun(t, ae, owner, b)
	pendingOf(t, ae, owner, child)
	got := mustStatus(t, ae.call("GET", "/v1/agents/runs/"+child, owner, nil), 200, "child").json
	if p, _ := got["parent"].(map[string]any); p["kind"] != "run" || p["id"] != parent {
		t.Fatalf("child's parent: %v", got["parent"])
	}
	list := mustStatus(t, ae.call("GET", "/v1/agents/runs?parent="+parent, owner, nil), 200, "children").json["data"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["id"] != child {
		t.Fatalf("children: %v", list)
	}
	if r := ae.call("GET", "/v1/agents/runs?parent=../x", owner, nil); r.status != 400 {
		t.Fatalf("bad parent filter: %d", r.status)
	}
	if d := mustStatus(t, ae.call("GET", "/v1/agents/runs?parent="+parent, viewer, nil), 200, "viewer children").json["data"].([]any); len(d) != 0 {
		t.Fatalf("viewer sees the owner's children: %v", d)
	}
	// The parent has finished; ?tree=1 still stops its running child.
	if r := ae.call("POST", "/v1/agents/runs/"+parent+"/cancel?tree=1", owner, nil); r.status != 200 && r.status != 202 {
		t.Fatalf("tree cancel: %d %s", r.status, r.text)
	}
	if run := waitRun(t, ae, owner, child); run["state"] != agentCancelled {
		t.Fatalf("child after tree cancel: %v", run["state"])
	}
	if r := ae.call("POST", "/v1/agents/runs/"+parent+"/cancel", owner, nil); r.status != 409 {
		t.Fatalf("cancel of a finished run without children: %d", r.status)
	}
}

func TestSpawnAgent(t *testing.T) {
	off := agentEnv(t, nil)
	newToolNode(t, off, toolCaps(false))
	o, _, p := copiedProject(t, off)
	if r := off.call("POST", "/v1/agents/runs", o, runBody(p, "read_file", "spawn_agent")); r.status != 403 || errCode(r) != "spawn_off" {
		t.Fatalf("spawn while off: %d %s", r.status, r.text)
	}

	ae := agentEnv(t, func(c *Config) { c.SpawnAgent = true })
	f, _ := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	if r := ae.call("POST", "/v1/agents/runs", owner, runBody(pid, "spawn_agent")); r.status != 400 {
		t.Fatalf("spawn_agent alone: %d %s", r.status, r.text)
	}
	var childTools []any
	newScript(f,
		callTools(toolCallOf("spawn_agent", Map{"task": "Read a.txt and say what it holds.", "tools": []any{"read_file"}})),
		func(b Map) []Map { // the helper's first (and only) step
			for _, x := range b["tools"].([]any) {
				childTools = append(childTools, x.(map[string]any)["function"].(map[string]any)["name"])
			}
			return answer("a.txt holds alpha")
		},
		func(b Map) []Map {
			c := toolMessage(t, b)
			if c["answer"] != "a.txt holds alpha" || c["state"] != agentCompleted || !strings.HasPrefix(c["child_run"].(string), "run_") {
				t.Errorf("spawn result: %v", c)
			}
			return answer("done with help")
		})
	b := runBody(pid, "read_file", "write_file", "spawn_agent")
	b["max_steps"] = 5
	id := startRun(t, ae, owner, b)
	run := waitRun(t, ae, owner, id)
	if run["state"] != agentCompleted || run["result"] != "done with help" || run["children"] != float64(1) || run["child_steps"] != float64(1) {
		t.Fatalf("parent: %v", run)
	}
	if len(childTools) != 1 || childTools[0] != "read_file" {
		t.Fatalf("helper's tools: %v (no spawn_agent, only what was asked)", childTools)
	}
	kids := mustStatus(t, ae.call("GET", "/v1/agents/runs?parent="+id, owner, nil), 200, "children").json["data"].([]any)
	if len(kids) != 1 {
		t.Fatalf("children: %v", kids)
	}
	kid := kids[0].(map[string]any)
	if p := kid["parent"].(map[string]any); p["kind"] != "run" || p["id"] != id || kid["max_steps"] != float64(4) {
		t.Fatalf("helper: %v", kid)
	}
	if got := eventTypes(openEvents(t, ae, owner, id, "").all(t)); !strings.Contains(got, "run.child_started") || !strings.Contains(got, "run.child_finished") {
		t.Fatalf("events: %s", got)
	}

	// SECURITY: no helper when the parent has no steps left (shared limits, B4).
	newScript(f, callTools(toolCallOf("spawn_agent", Map{"task": "x"})))
	b = runBody(pid, "read_file", "spawn_agent")
	b["max_steps"] = 1
	id = startRun(t, ae, owner, b)
	if run := waitRun(t, ae, owner, id); run["children"] != nil {
		t.Fatalf("a helper started without steps left: %v", run)
	}
	refused := false
	for _, ev := range openEvents(t, ae, owner, id, "").all(t) {
		if pl, _ := ev.data["payload"].(map[string]any); ev.typ == "tool.failed" && pl["code"] == "budget_exhausted" {
			refused = true
		}
	}
	if !refused {
		t.Fatal("spawn without steps left was not refused with budget_exhausted")
	}
	// A helper with a tool the parent lacks is refused.
	newScript(f, callTools(toolCallOf("spawn_agent", Map{"task": "x", "tools": []any{"write_file"}})), func(b Map) []Map {
		if c := toolMessage(t, b); toolErrCode(c) != "invalid_arguments" {
			t.Errorf("spawn with a foreign tool: %v", c)
		}
		return answer("ok")
	})
	id = startRun(t, ae, owner, runBody(pid, "read_file", "spawn_agent"))
	if run := waitRun(t, ae, owner, id); run["children"] != nil {
		t.Fatalf("a refused helper was counted: %v", run["children"])
	}
}

// TestSpawnChildWaiting checks that a helper's approval card is announced on the parent's
// stream (run.child_waiting) and is decided against the helper's own run id.
func TestSpawnChildWaiting(t *testing.T) {
	ae := agentEnv(t, func(c *Config) { c.SpawnAgent = true })
	f, _ := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	newScript(f,
		callTools(toolCallOf("spawn_agent", Map{"task": "Write b.txt.", "tools": []any{"write_file"}})),
		callTools(toolCallOf("write_file", Map{"path": "b.txt", "text": "beta"})), // helper step 1
		func(b Map) []Map { return answer("helper wrote it") },                    // helper step 2
		func(b Map) []Map { return answer("parent done") })
	b := runBody(pid, "read_file", "write_file", "spawn_agent")
	b["max_steps"] = 6
	id := startRun(t, ae, owner, b)
	var kid string
	waitUntil(t, "a helper", func() bool {
		d, _ := mustStatus(t, ae.call("GET", "/v1/agents/runs?parent="+id, owner, nil), 200, "children").json["data"].([]any)
		if len(d) == 1 {
			kid, _ = d[0].(map[string]any)["id"].(string)
		}
		return kid != ""
	})
	a := pendingOf(t, ae, owner, kid)
	// SECURITY: the parent's run id does not hold the helper's card; deciding there is refused.
	if r := ae.call("GET", "/v1/agents/runs/"+id+"/approvals", owner, nil); r.status != 200 || len(r.json["data"].([]any)) != 0 {
		t.Fatalf("parent approvals: %d %s", r.status, r.text)
	}
	// The parent announces the card a moment after it appears; an answer before that leaves nothing to announce.
	seen := false
	for events := openEvents(t, ae, owner, id, ""); !seen; {
		ev, more := events.next(t)
		if !more {
			t.Fatal("no run.child_waiting on the parent")
		}
		if ev.typ == "run.child_waiting" {
			pl, _ := ev.data["payload"].(map[string]any)
			if pl["child_run"] != kid || pl["approval_id"] != a["id"] || pl["tool"] != "write_file" || pl["arguments"] != nil {
				t.Fatalf("child_waiting payload: %v", pl)
			}
			seen = true
		}
	}
	mustStatus(t, decide(ae, owner, kid, Map{"approval_id": a["id"], "decision": "approve",
		"arguments_sha256": a["arguments_sha256"]}), 200, "decide on the helper")
	if run := waitRun(t, ae, owner, id); run["state"] != agentCompleted || run["result"] != "parent done" {
		t.Fatalf("parent: %v", run)
	}
}
