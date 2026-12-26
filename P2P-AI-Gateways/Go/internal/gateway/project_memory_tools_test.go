package gateway

// project_memory_tools_test.go -- tests for the project-memory gateway toolkit (project_memory_tools.go).

import (
	"fmt"
	"strings"
	"testing"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/contextpool"
)

func TestProjectMemoryRoute(t *testing.T) {
	ae := agentEnv(t, func(c *Config) { poolOn(c) })
	newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	call := func(key, tool string, args Map) resp {
		return ae.call("POST", "/v1/projects/"+pid+"/workspace/tools/"+tool, key, Map{"arguments": args})
	}

	// SECURITY: viewer can read but cannot write or delete memory.
	if r := call(viewer, "memory_put", Map{"key": "arch", "kind": "decision", "note": "x"}); r.status != 403 {
		t.Fatalf("viewer put: %d %s", r.status, r.text)
	}
	if r := call(viewer, "memory_delete", Map{"key": "arch"}); r.status != 403 {
		t.Fatalf("viewer delete: %d %s", r.status, r.text)
	}

	r := mustStatus(t, call(owner, "memory_put", Map{
		"key":   "api.auth",
		"kind":  "decision",
		"note":  "Use bearer\x1b[31m tokens",
		"links": []string{"db.schema", "api.auth", "db.schema"},
	}), 200, "put 1")
	if strings.Contains(r.text, "\\u001b") || !strings.Contains(r.text, `"untrusted":true`) || !strings.Contains(r.text, `"links":["db.schema"]`) {
		t.Fatalf("put 1: %s", r.text)
	}
	mustStatus(t, call(owner, "memory_put", Map{
		"key":  "db.schema",
		"kind": "fact",
		"note": "Primary store is SQLite WAL mode.",
	}), 200, "put 2")

	// Filter by kind and query substring.
	if r := mustStatus(t, call(viewer, "memory_list", Map{"kind": "fact"}), 200, "list fact"); !strings.Contains(r.text, "db.schema") || strings.Contains(r.text, "api.auth") {
		t.Fatalf("list fact: %s", r.text)
	}
	if r := mustStatus(t, call(viewer, "memory_list", Map{"query": "sqlite"}), 200, "list query"); !strings.Contains(r.text, "db.schema") || strings.Contains(r.text, "api.auth") {
		t.Fatalf("list query: %s", r.text)
	}

	// Deleting a linked key removes dangling links from other entries.
	mustStatus(t, call(owner, "memory_delete", Map{"key": "db.schema"}), 200, "delete")
	after := mustStatus(t, call(viewer, "memory_list", Map{}), 200, "list after delete")
	if strings.Contains(after.text, "db.schema") {
		t.Fatalf("dangling link survived delete: %s", after.text)
	}

	// Invalid inputs fail closed.
	bad := map[string][2]any{
		"bad key":      {"memory_put", Map{"key": "../escape", "kind": "fact", "note": "x"}},
		"bad kind":     {"memory_put", Map{"key": "k1", "kind": "secret", "note": "x"}},
		"empty note":   {"memory_put", Map{"key": "k1", "kind": "fact", "note": "   "}},
		"long note":    {"memory_put", Map{"key": "k1", "kind": "fact", "note": strings.Repeat("a", contextpool.MaxMemoryNote+1)}},
		"bad link":     {"memory_put", Map{"key": "k1", "kind": "fact", "note": "x", "links": []string{"../x"}}},
		"missing key":  {"memory_delete", Map{"key": "no-such-key"}},
		"unknown list": {"memory_list", Map{"kind": "bogus"}},
	}
	for name, b := range bad {
		if r := call(owner, b[0].(string), b[1].(Map)); !strings.Contains(r.text, "invalid_argument") && !strings.Contains(r.text, "not_found") && r.status < 400 {
			t.Errorf("%s accepted: %s", name, r.text)
		}
	}

	// Cap is enforced.
	filled := false
	for i := 0; i < contextpool.MaxMemoryEntries+5; i++ {
		if r := call(owner, "memory_put", Map{"key": fmt.Sprintf("item-%d", i), "kind": "entity", "note": "n"}); strings.Contains(r.text, "memory_full") {
			filled = true
			break
		}
	}
	if !filled {
		t.Fatal("project memory never enforced MaxMemoryEntries")
	}
}

func TestProjectMemoryInRunsRequiresApproval(t *testing.T) {
	ae := agentEnv(t, func(c *Config) { poolOn(c) })
	f, _ := newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	if r := ae.call("POST", "/v1/agents/runs", viewer, runBody(pid, "memory_put")); r.status != 403 {
		t.Fatalf("viewer run with memory_put: %d %s", r.status, r.text)
	}
	newScript(f, callTools(toolCallOf("memory_list", Map{})), callTools(toolCallOf("memory_put", Map{"key": "run.note", "kind": "convention", "note": "use gofmt"})), func(b Map) []Map { return answer("saved") })
	id := startRun(t, ae, owner, runBody(pid, "memory_list", "memory_put"))
	a := pendingOf(t, ae, owner, id)
	if a["tool"] != "memory_put" || a["access"] != "write" {
		t.Fatalf("approval: %v", a)
	}
	if r := ae.call("POST", "/v1/projects/"+pid+"/workspace/tools/memory_list", owner, Map{"arguments": Map{}}); strings.Contains(r.text, "run.note") {
		t.Fatalf("memory persisted before approval: %s", r.text)
	}
	mustStatus(t, decide(ae, owner, id, Map{"approval_id": a["id"], "decision": "approve", "arguments_sha256": a["arguments_sha256"]}), 200, "approve")
	if run := waitRun(t, ae, owner, id); run["state"] != agentCompleted {
		t.Fatalf("run: %v", run)
	}
	if r := ae.call("POST", "/v1/projects/"+pid+"/workspace/tools/memory_list", owner, Map{"arguments": Map{}}); !strings.Contains(r.text, "run.note") {
		t.Fatalf("memory missing after approval: %s", r.text)
	}
}
