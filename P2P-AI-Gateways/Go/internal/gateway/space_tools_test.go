package gateway

// Tests of the `space` toolkit (space_tools.go, PSB-16) with the fake provider of spaces_test.go.

import (
	"context"
	"testing"
	"time"
)

// spaceToolEnv runs one tool of the toolkit the way an agent run does.
func spaceToolEnv(t *testing.T, mod func(*Config)) (*attachEnv, *spaceNode, func(scope, key, name string, args Map) (Map, bool)) {
	t.Helper()
	ae, n := spaceSetup(t, func(c *Config) {
		c.SpacesAgents = true
		if mod != nil {
			mod(c)
		}
	})
	g := ae.gw
	return ae, n, func(scope, key, name string, args Map) (Map, bool) {
		t.Helper()
		k := g.Keys.Authenticate(key)
		if k == nil {
			t.Fatal("no such key")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		res, isErr, e := gatewayToolHandlers[name](g, &toolCall{ctx: ctx, key: k, keyID: k.ID, need: g.Keys.TrustOf(k), scope: scope,
			tool: workspaceTools[name], args: args, timeout: 10 * time.Second})
		if e != nil {
			t.Fatalf("%s: %s", name, e.msg)
		}
		return res, isErr
	}
}

// addRun puts a run in the store, which is all the toolkit asks of it.
func addRun(ae *attachEnv, id string) {
	s := ae.gw.agents
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runs[id] = &agentRun{ID: id}
}

func spaceToolCode(res Map) string {
	e, _ := res["error"].(Map)
	c, _ := e["code"].(string)
	return c
}

func TestSpaceToolsAreOffAndCountAsProvider(t *testing.T) {
	ae, _ := spaceSetup(t, nil)
	for _, name := range []string{"space_open", "space_exec", "space_write", "space_read", "space_page", "space_close"} {
		tool := workspaceTools[name]
		if ae.gw.toolOffered(tool) {
			t.Fatalf("%s is offered without GATEWAY_SPACES_AGENTS", name)
		}
		if toolPlace(tool) != placeProvider {
			t.Fatalf("%s: place %s", name, toolPlace(tool))
		}
		read := name == "space_read" || name == "space_page"
		if toolNeedsApproval(tool) == read {
			t.Fatalf("%s: approval %s", name, toolApproval(tool))
		}
	}
}

func TestSpaceToolsOnlyInsideARun(t *testing.T) {
	ae, n, run := spaceToolEnv(t, nil)
	key := ae.userKey(0)
	// No run: an MCP session has no approval step, so nothing opens.
	for _, scope := range []string{"", "mcp", "run-that-is-gone"} {
		if res, isErr := run(scope, key, "space_open", Map{"image": "node:22-alpine"}); !isErr || spaceToolCode(res) != "spaces_not_allowed" {
			t.Fatalf("scope %q: %v", scope, res)
		}
	}
	// A person's own workspace looks like none to a model.
	id := openSpace(t, ae, key, Map{"image": "node:22-alpine"})
	k := ae.gw.Keys.Authenticate(key)
	if _, e := ae.gw.spaces.find(k, id); e != nil {
		t.Fatal(e.msg)
	}
	addRun(ae, "run-a")
	for _, name := range []string{"space_exec", "space_write", "space_read", "space_page", "space_close"} {
		res, isErr := run("run-a", key, name, Map{"space_id": id, "command": "id", "path": "a", "text": "x", "port": 80.0})
		if !isErr || spaceToolCode(res) != "not_found" {
			t.Fatalf("%s reached the person's space: %v", name, res)
		}
	}
	if len(n.sent("exec")) != 0 || len(n.sent("put")) != 0 {
		t.Fatal("something reached the provider")
	}
}

func TestSpaceToolsLife(t *testing.T) {
	ae, n, run := spaceToolEnv(t, nil)
	key, other := ae.userKey(0), ae.userKey(0)
	addRun(ae, "run-a")
	addRun(ae, "run-b")
	res, isErr := run("run-a", key, "space_open", Map{"image": "node:22-alpine", "title": "Try"})
	id, _ := res["space_id"].(string)
	if isErr || res["state"] != "open" || id == "" {
		t.Fatalf("open: %v", res)
	}
	if o := n.sent("open")[0]; o["kind"] != "container" || o["image"] != "node:22-alpine" || o["idle_s"] != 900.0 || o["ttl_s"] != 3600.0 {
		t.Fatalf("space_open: %v", o)
	}
	if res, isErr = run("run-a", key, "space_exec", Map{"space_id": id, "command": "echo hi"}); isErr || res["output"] != "hi\n" || res["exit_code"] != 0 {
		t.Fatalf("exec: %v", res)
	}
	if res, isErr = run("run-a", key, "space_write", Map{"space_id": id, "path": "a/b.txt", "text": "hello"}); isErr || res["size"] != 5 {
		t.Fatalf("write: %v", res)
	}
	if res, isErr = run("run-a", key, "space_read", Map{"space_id": id, "path": "a/b.txt"}); isErr || res["text"] != "hello" || res["truncated"] != false {
		t.Fatalf("read: %v", res)
	}
	if res, isErr = run("run-a", key, "space_write", Map{"space_id": id, "path": "../x", "text": "x"}); !isErr {
		t.Fatalf("path: %v", res)
	}
	for _, path := range []string{"x", "/a b", "/a\r\nHost: b"} {
		if res, isErr = run("run-a", key, "space_page", Map{"space_id": id, "port": 80.0, "path": path}); !isErr || spaceToolCode(res) != "invalid_arguments" {
			t.Fatalf("page %q: %v", path, res)
		}
	}
	// Another run of the same key, and another key, reach nothing.
	for _, who := range [][2]string{{"run-b", key}, {"run-a", other}} {
		if res, isErr = run(who[0], who[1], "space_close", Map{"space_id": id}); !isErr || spaceToolCode(res) != "not_found" {
			t.Fatalf("close by %v: %v", who[0], res)
		}
	}
	if res, isErr = run("run-a", key, "space_close", Map{"space_id": id}); isErr || res["closed"] != true {
		t.Fatalf("close: %v", res)
	}
}
