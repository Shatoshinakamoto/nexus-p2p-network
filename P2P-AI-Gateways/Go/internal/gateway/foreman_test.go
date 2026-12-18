package gateway

// foreman_test.go — NR-10 part 1 (foreman.go): run grants for tools nodes. Covers the happy path (grant command to
// the tools node, a model call routed to a model node), budgets, width, revoke, ownership, hostile bodies and the
// off switch. Fake nodes over loopback only.

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

type grantLog struct {
	mu    sync.Mutex
	items []Map
}

func (g *grantLog) add(m Map) {
	g.mu.Lock()
	g.items = append(g.items, m)
	g.mu.Unlock()
}

func (g *grantLog) len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.items)
}

func (g *grantLog) at(i int) Map {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.items[i]
}

func foremanEnv(t *testing.T, on bool) (*attachEnv, *fakeNode, *fakeNode, *grantLog) {
	t.Helper()
	ae := setupAttach(t, func(c *Config) {
		c.Fabric = defaultFabric()
		if on {
			c.Fabric.Foreman = "on"
		}
	})
	model := newFakeNode(t, ae)
	model.attach(enroll)
	model.run()
	t.Cleanup(model.shutdown)
	grants := &grantLog{}
	tools := newFakeNode(t, ae)
	tools.extraCaps = Map{"role": "tools", "features": []any{foremanFeature}}
	tools.onCmd = func(cmd Map) {
		if cmd["type"] == foremanGrantField || cmd["type"] == "run_grant_revoke" {
			grants.add(cmd)
		}
	}
	tools.attach(enroll)
	tools.run()
	t.Cleanup(tools.shutdown)
	return ae, model, tools, grants
}

func userMsg(content string) []Map { return []Map{{"role": "user", "content": content}} }

func TestForemanGrantAndModelCall(t *testing.T) {
	ae, model, tools, grants := foremanEnv(t, true)
	key := ae.userKey(-1)
	r := ae.call("POST", "/v1/foreman/grants", key, Map{"model": "m", "goal": "fix the build", "max_calls": 2, "width": 1, "ttl_s": 120})
	if r.status != 201 {
		t.Fatalf("create: %d %s", r.status, r.text)
	}
	gid, _ := r.json["id"].(string)
	if !foremanGrantRe.MatchString(gid) || !strings.HasPrefix(fmt.Sprint(r.json["node"]), "docker-live-node") || r.json["state"] != "active" {
		t.Fatalf("grant view: %v", r.json)
	}
	waitFor(t, func() bool { return grants.len() == 1 }, "the tools node gets the signed run_grant command")
	if body, _ := grants.at(0)[foremanGrantField].(Map); body["grant_id"] != gid || body["model"] != "m" {
		t.Fatalf("run_grant body: %v", grants.at(0))
	}
	// The model node cannot use the tools node's grant (CWE-639).
	if st, _ := model.post("/v1/node/model_call", model.token, Map{"grant_id": gid, "messages": userMsg("hi")}); st != 404 {
		t.Fatalf("other node used the grant: %d", st)
	}
	// Hostile bodies: the node may not pick the model, add workspace/session ids, or send unknown fields.
	for name, body := range map[string]Map{
		"model field":   {"grant_id": gid, "model": "other", "messages": userMsg("hi")},
		"workspace id":  {"grant_id": gid, "workspace_id": "ws", "messages": userMsg("hi")},
		"bad messages":  {"grant_id": gid, "messages": "x"},
		"bad options":   {"grant_id": gid, "messages": userMsg("hi"), "options": Map{"num_predict": "lots"}},
		"no grant":      {"messages": userMsg("hi")},
		"grant pattern": {"grant_id": "../x", "messages": userMsg("hi")},
	} {
		if st, _ := tools.post("/v1/node/model_call", tools.token, body); st != 400 && st != 404 {
			t.Errorf("%s: %d", name, st)
		}
	}
	// A real call is routed by the gateway to the model node and answered.
	st, out := tools.post("/v1/node/model_call", tools.token, Map{"grant_id": gid, "messages": userMsg("hi")})
	if st != 200 {
		t.Fatalf("model call: %d %v", st, out)
	}
	if msg, _ := out["message"].(Map); msg["content"] != "hello world" {
		t.Fatalf("answer: %v", out)
	}
	// The second call spends the budget; the third is refused.
	if st, _ := tools.post("/v1/node/model_call", tools.token, Map{"grant_id": gid, "messages": userMsg("again")}); st != 200 {
		t.Fatalf("second call: %d", st)
	}
	if st, out := tools.post("/v1/node/model_call", tools.token, Map{"grant_id": gid, "messages": userMsg("more")}); st != 429 || out["error"].(Map)["code"] != "budget_exhausted" {
		t.Fatalf("over budget: %d %v", st, out)
	}
	v := ae.call("GET", "/v1/foreman/grants/"+gid, key, nil)
	if v.status != 200 || v.json["calls"] != 2.0 || v.json["tokens"].(float64) <= 0 {
		t.Fatalf("usage view: %d %v", v.status, v.json)
	}
	// Another user's key sees nothing (CWE-639).
	if r := ae.call("GET", "/v1/foreman/grants/"+gid, ae.userKey(-1), nil); r.status != 404 {
		t.Fatalf("other user read the grant: %d", r.status)
	}
}

func TestForemanRevokeAndCreateValidation(t *testing.T) {
	ae, _, tools, grants := foremanEnv(t, true)
	key := ae.userKey(-1)
	for name, body := range map[string]Map{
		"unknown field": {"model": "m", "admin": true},
		"width 0":       {"model": "m", "width": 0},
		"fraction":      {"model": "m", "max_calls": 1.5},
		"ttl too long":  {"model": "m", "ttl_s": 999999},
		"bad trust":     {"model": "m", "trust": "root"},
		"no model":      {"max_calls": 3},
		"string budget": {"model": "m", "max_tokens": "1e9"},
	} {
		if r := ae.call("POST", "/v1/foreman/grants", key, body); r.status != 400 && r.status != 404 {
			t.Errorf("%s: %d %s", name, r.status, r.text)
		}
	}
	r := ae.call("POST", "/v1/foreman/grants", key, Map{"model": "m", "goal": "g"})
	if r.status != 201 {
		t.Fatalf("create: %d %s", r.status, r.text)
	}
	gid := r.json["id"].(string)
	// A stricter trust floor than any attached node finds no tools node (fail closed, NIST AC-4).
	if r := ae.call("POST", "/v1/foreman/grants", key, Map{"model": "m", "goal": "g", "trust": "private"}); r.status != 503 {
		t.Fatalf("private grant with only trusted nodes: %d %s", r.status, r.text)
	}
	if d := ae.call("DELETE", "/v1/foreman/grants/"+gid, key, nil); d.status != 200 || d.json["state"] != "revoked" {
		t.Fatalf("revoke: %d %v", d.status, d.json)
	}
	if st, out := tools.post("/v1/node/model_call", tools.token, Map{"grant_id": gid, "messages": userMsg("hi")}); st != 410 {
		t.Fatalf("revoked grant used: %d %v", st, out)
	}
	waitFor(t, func() bool { return grants.len() == 2 && grants.at(1)["type"] == "run_grant_revoke" }, "the node is told to stop")
}

func TestForemanOffByDefault(t *testing.T) {
	ae, _, tools, _ := foremanEnv(t, false)
	if r := ae.call("POST", "/v1/foreman/grants", ae.userKey(-1), Map{"model": "m", "goal": "g"}); r.status != 404 {
		t.Fatalf("grants route with the feature off: %d", r.status)
	}
	if st, _ := tools.post("/v1/node/model_call", tools.token, Map{"grant_id": "fg_000000000000000000000000", "messages": userMsg("hi")}); st != 404 {
		t.Fatalf("model_call with the feature off: %d", st)
	}
}

func TestForemanGoalReachesNodeAndReportEndsGrant(t *testing.T) {
	ae, model, tools, grants := foremanEnv(t, true)
	key := ae.userKey(-1)
	r := ae.call("POST", "/v1/foreman/grants", key, Map{"model": "m", "goal": "add a README"})
	if r.status != 201 {
		t.Fatalf("create: %d %s", r.status, r.text)
	}
	gid := r.json["id"].(string)
	waitFor(t, func() bool { return grants.len() == 1 }, "run_grant delivered")
	if body := grants.at(0)[foremanGrantField].(Map); body["goal"] != "add a README" || body["workspace_id"] != nil {
		t.Fatalf("run_grant body: %v", body)
	}
	// Bad reports, and a report from another node, are refused.
	for name, body := range map[string]Map{
		"bad status":   {"grant_id": gid, "status": "great", "steps": 1, "summary": ""},
		"neg steps":    {"grant_id": gid, "status": "done", "steps": -1, "summary": ""},
		"long summary": {"grant_id": gid, "status": "done", "steps": 1, "summary": strings.Repeat("s", foremanMaxSummary+1)},
		"extra field":  {"grant_id": gid, "status": "done", "steps": 1, "summary": "", "x": 1},
	} {
		if st, _ := tools.post("/v1/node/foreman_report", tools.token, body); st != 400 {
			t.Errorf("%s: %d", name, st)
		}
	}
	if st, _ := model.post("/v1/node/foreman_report", model.token, Map{"grant_id": gid, "status": "done", "steps": 1, "summary": "x"}); st != 404 {
		t.Fatalf("other node reported: %d", st)
	}
	if st, _ := tools.post("/v1/node/foreman_report", tools.token, Map{"grant_id": gid, "status": "done", "steps": 3, "summary": "wrote README.md"}); st != 200 {
		t.Fatalf("report: %d", st)
	}
	if st, _ := tools.post("/v1/node/foreman_report", tools.token, Map{"grant_id": gid, "status": "done", "steps": 3, "summary": "again"}); st != 409 {
		t.Fatalf("second report: %d", st)
	}
	v := ae.call("GET", "/v1/foreman/grants/"+gid, key, nil)
	rep, _ := v.json["report"].(Map)
	if v.json["state"] != "finished" || rep["summary"] != "wrote README.md" || rep["untrusted"] != true {
		t.Fatalf("view after report: %v", v.json)
	}
	if st, _ := tools.post("/v1/node/model_call", tools.token, Map{"grant_id": gid, "messages": userMsg("hi")}); st != 410 {
		t.Fatalf("call after report: %d", st)
	}
}

func TestForemanNeedsOptInAndProjectCopy(t *testing.T) {
	ae, _, tools, _ := foremanEnv(t, true)
	// A tools node without foreman_v1 is never chosen (the operator did not opt in).
	ae.gw.attach.mu.Lock()
	ae.gw.attach.peers[tools.peer].caps["features"] = []any{}
	ae.gw.attach.mu.Unlock()
	owner, _ := projectKey(t, ae.env)
	pid := newProject(t, ae.env, owner, "Foreman")
	if r := ae.call("POST", "/v1/foreman/grants", owner, Map{"model": "m", "goal": "g"}); r.status != 503 {
		t.Fatalf("no opted-in node: %d %s", r.status, r.text)
	}
	ae.gw.attach.mu.Lock()
	ae.gw.attach.peers[tools.peer].caps["features"] = []any{foremanFeature}
	ae.gw.attach.mu.Unlock()
	// A project without a ready copy: 409; someone else's project: 404.
	if r := ae.call("POST", "/v1/foreman/grants", owner, Map{"model": "m", "goal": "g", "project_id": pid}); r.status != 409 {
		t.Fatalf("no copy: %d %s", r.status, r.text)
	}
	other, _ := projectKey(t, ae.env)
	if r := ae.call("POST", "/v1/foreman/grants", other, Map{"model": "m", "goal": "g", "project_id": pid}); r.status != 404 {
		t.Fatalf("outsider: %d %s", r.status, r.text)
	}
	// With a ready copy on the tools node, the grant goes there and names the copy's workspace.
	a := ae.gw.attach
	a.wsync.mu.Lock()
	a.wsync.initLocked()
	a.wsync.projects[copyKey(pid, "")] = &projectSync{PeerID: tools.peer, WorkspaceID: nodeWorkspaceID(pid), State: "ready"}
	a.wsync.mu.Unlock()
	r := ae.call("POST", "/v1/foreman/grants", owner, Map{"model": "m", "goal": "g", "project_id": pid})
	if r.status != 201 || r.json["project_id"] != pid {
		t.Fatalf("with copy: %d %s", r.status, r.text)
	}
	foremen.mu.Lock()
	fg := foremen.grants[r.json["id"].(string)]
	ws := fg.WorkspaceID
	foremen.mu.Unlock()
	if ws != nodeWorkspaceID(pid) {
		t.Fatalf("workspace: %s", ws)
	}
}
