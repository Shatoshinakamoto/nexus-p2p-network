package gateway

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSessionHistoryLifecycleAndSecurity(t *testing.T) {
	e, _ := uploadTestEnv(t, nil)
	owner, ownerID := projectKey(t, e)
	vw, vwID := projectKey(t, e)
	out, _ := projectKey(t, e)
	pid := newProject(t, e, owner, "History")
	mustStatus(t, e.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{vwID: "viewer"}}), 200, "members")

	s := mustStatus(t, e.call("POST", "/v1/projects/"+pid+"/sessions", owner, Map{"title": "chat-1"}), 201, "session")
	sid := s.json["id"].(string)
	path := "/v1/sessions/" + sid + "/messages"

	// Append two messages as owner (editor+).
	m1 := mustStatus(t, e.call("POST", path, owner, Map{"role": "user", "content": "hello", "model": "m1"}), 201, "m1")
	if int(m1.json["seq"].(float64)) != 1 || m1.json["role"] != "user" {
		t.Fatalf("m1 = %s", m1.text)
	}
	m2 := mustStatus(t, e.call("POST", path, owner, Map{"role": "assistant", "content": "world", "job_id": "job-1"}), 201, "m2")
	if int(m2.json["seq"].(float64)) != 2 {
		t.Fatalf("m2 = %s", m2.text)
	}

	// Viewer may paginate GET, but may not POST.
	p1 := mustStatus(t, e.call("GET", path+"?limit=1", vw, nil), 200, "page1")
	if len(p1.json["data"].([]any)) != 1 || p1.json["has_more"] != true || int(p1.json["next_after"].(float64)) != 1 {
		t.Fatalf("page1 = %s", p1.text)
	}
	p2 := mustStatus(t, e.call("GET", path+"?after=1&limit=10", vw, nil), 200, "page2")
	if len(p2.json["data"].([]any)) != 1 || p2.json["has_more"] != false || int(p2.json["next_after"].(float64)) != 2 {
		t.Fatalf("page2 = %s", p2.text)
	}
	mustStatus(t, e.call("POST", path, vw, Map{"role": "user", "content": "nope"}), 403, "viewer POST")

	// Non-member receives 404 (CWE-639).
	mustStatus(t, e.call("GET", path, out, nil), 404, "outsider GET")
	mustStatus(t, e.call("POST", path, out, Map{"role": "user", "content": "x"}), 404, "outsider POST")

	// Invalid role, unknown field, oversized content, bad cursors refused (CWE-20, CWE-400).
	for _, body := range []Map{
		{"role": "admin", "content": "bad"},
		{"role": "user", "content": "bad", "extra": true},
		{"role": "user", "content": strings.Repeat("a", maxSessionMessageBytes+1)},
	} {
		r := e.call("POST", path, owner, body)
		if r.status != 400 && r.status != 413 {
			t.Fatalf("bad POST %+v got %d: %s", body["role"], r.status, r.text)
		}
	}
	mustStatus(t, e.call("GET", path+"?after=-1", vw, nil), 400, "bad after")
	mustStatus(t, e.call("GET", path+"?limit=999", vw, nil), 400, "bad limit")

	// Reload from disk preserves persisted history.
	reloaded, err := NewProjectStore(e.gw.projects.dir)
	if err != nil {
		t.Fatalf("reload store: %v", err)
	}
	msgs, _, _, err := reloaded.ListSessionMessages(pid, sid, 0, 10)
	if err != nil || len(msgs) != 2 || msgs[0].Content != "hello" || msgs[1].Content != "world" {
		t.Fatalf("reloaded msgs = %+v err=%v", msgs, err)
	}

	// Delete removes the .sessions folder cleanly.
	sessDir := filepath.Join(e.gw.projects.dir, pid+".sessions")
	if _, err := os.Stat(sessDir); err != nil {
		t.Fatalf("expected session dir to exist: %v", err)
	}
	mustStatus(t, e.call("DELETE", "/v1/projects/"+pid, owner, nil), 200, "delete project")
	if _, err := os.Stat(sessDir); !os.IsNotExist(err) {
		t.Fatalf("expected session dir removed after Delete, err=%v", err)
	}

	// Direct store cap test for maxSessionMessages.
	pid2 := newProject(t, e, owner, "Cap")
	s2 := mustStatus(t, e.call("POST", "/v1/projects/"+pid2+"/sessions", owner, Map{"title": "full"}), 201, "session2")
	sid2 := s2.json["id"].(string)
	for i := 0; i < maxSessionMessages; i++ {
		if _, err := e.gw.projects.AppendSessionMessage(pid2, sid2, SessionMessage{Role: "user", Content: "x", CreatedBy: ownerID}); err != nil {
			t.Fatalf("append %d failed: %v", i, err)
		}
	}
	mustStatus(t, e.call("POST", "/v1/sessions/"+sid2+"/messages", owner, Map{"role": "user", "content": "over"}), 409, "cap POST")
}
