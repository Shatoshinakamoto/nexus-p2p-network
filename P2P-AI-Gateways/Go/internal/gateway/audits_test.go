package gateway

// Purpose: AUDIT-SEC-11: the audit plan route: off by default, statement needed, no address field, hostile names refused,
// a project only for people who can read it (CWE-639), and steps that run code are never placed in the network.

import (
	"path/filepath"
	"strings"
	"testing"
)

func planOf(t *testing.T, r resp) (types, steps string) {
	t.Helper()
	p := r.json["plan"].(map[string]any)
	for _, x := range p["types"].([]any) {
		types += " " + x.(map[string]any)["id"].(string)
	}
	for _, x := range p["steps"].([]any) {
		s := x.(map[string]any)
		steps += " " + s["id"].(string) + "@" + s["where"].(string)
		if s["runs_project_code"] == true && (s["where"] != "own-computer" || s["needs_approval"] != true) {
			t.Errorf("a step that runs code: %v", s)
		}
	}
	return types + " ", steps + " "
}

func TestAuditPlanRoute(t *testing.T) {
	off, _ := uploadTestEnv(t, nil)
	key, _ := projectKey(t, off)
	mine := Map{"statement": "own_code"}
	mustStatus(t, off.call("POST", "/v1/audits/plan", key, Map{"files": []any{"a.c"}, "authorization": mine}), 404, "off by default")

	e, _ := uploadTestEnv(t, func(c *Config) {
		c.NodeListen, c.NodeKeyFile = "127.0.0.1:0", filepath.Join(t.TempDir(), "node.key")
		c.Exec = "all"
		c.OfflineLab = "on"
		c.OfflineLabEngines = []string{"native"}
	})
	owner, _ := projectKey(t, e)
	out, _ := projectKey(t, e)
	ask := func(key string, b Map) resp { return e.call("POST", "/v1/audits/plan", key, b) }

	mustStatus(t, ask("", Map{"files": []any{"a.c"}, "authorization": mine}), 401, "no key")
	for why, b := range map[string]Map{
		"no statement":   {"files": []any{"a.c"}},
		"address":        {"files": []any{"a.c"}, "authorization": mine, "url": "http://10.0.0.1/"},
		"no target":      {"authorization": mine},
		"two targets":    {"files": []any{"a.c"}, "project_id": "p", "authorization": mine},
		"depth":          {"files": []any{"a.c"}, "authorization": mine, "depth": "all"},
		"absolute":       {"files": []any{"/etc/passwd"}, "authorization": mine},
		"parent":         {"files": []any{"a/../../b"}, "authorization": mine},
		"control":        {"files": []any{"a\nb.c"}, "authorization": mine},
		"long name":      {"files": []any{strings.Repeat("a", maxAuditName+1)}, "authorization": mine},
		"not a name":     {"files": []any{7}, "authorization": mine},
		"too many names": {"files": make([]any, maxAuditNames+1), "authorization": mine},
	} {
		mustStatus(t, ask(owner, b), 400, why)
	}

	types, steps := planOf(t, mustStatus(t, ask(owner, Map{"files": []any{"drivers/net/Kconfig", "a.c", "token.sol"}, "authorization": mine}), 200, "names"))
	if !strings.Contains(types, " c-cpp ") || !strings.Contains(steps, " nx-rules@lab ") || !strings.Contains(steps, " slither@own-computer ") {
		t.Fatalf("types%s steps%s", types, steps)
	}

	// A project: its text counts too, and the answer holds the ready lab body.
	pid := newProject(t, e, owner, "Kernel fix")
	f := simpleUpload(t, e, owner, "fix.patch", []byte("diff --git a/net/core/dev.c b/net/core/dev.c\n--- a/net/core/dev.c\n+++ b/net/core/dev.c\n"))
	mustStatus(t, commitTo(e, owner, pid, 0, Map{"path": "0001-fix.patch", "file_id": f}), 200, "commit")
	mustStatus(t, ask(out, Map{"project_id": pid, "authorization": mine}), 404, "a stranger")
	r := mustStatus(t, ask(owner, Map{"project_id": pid, "authorization": mine}), 200, "project")
	if types, steps = planOf(t, r); !strings.Contains(types, "patch") || !strings.Contains(steps, " kernel-boot@own-computer ") {
		t.Fatalf("types%s steps%s", types, steps)
	}
	lab := r.json["lab_request"].(map[string]any)
	if _, _, _, err := e.gw.parseLabRequest(lab); err != nil {
		t.Errorf("the lab refuses the prepared body: %v", err)
	}
}
