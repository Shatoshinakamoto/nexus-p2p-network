// versions_test.go covers the workspace version history (versions.go, G5): counts per version,
// source labels, the restore entry, viewer access, a non-member's 404, and bad parameters.
package gateway

import "testing"

func TestWorkspaceVersionHistory(t *testing.T) {
	e, _ := uploadTestEnv(t, nil)
	owner, ownerID := projectKey(t, e)
	other, _ := projectKey(t, e)
	pid := newProject(t, e, owner, "History")
	a := simpleUpload(t, e, owner, "a.txt", []byte("alpha\n"))
	b := simpleUpload(t, e, owner, "b.txt", []byte("bravo\n"))

	mustStatus(t, commitTo(e, owner, pid, 0, Map{"path": "one.txt", "file_id": a}, Map{"path": "two.txt", "file_id": a}), 200, "v1")
	mustStatus(t, commitTo(e, owner, pid, 1, Map{"path": "one.txt", "file_id": b}, Map{"path": "two.txt", "delete": true}, Map{"path": "three.txt", "file_id": a}), 200, "v2")

	r := mustStatus(t, e.call("GET", "/v1/projects/"+pid+"/workspace/versions", owner, nil), 200, "list")
	data := r.json["data"].([]any)
	if len(data) != 2 || r.json["current_version"] != float64(2) {
		t.Fatalf("list: %s", r.text)
	}
	v2 := data[0].(map[string]any) // newest first
	if v2["version"] != float64(2) || v2["added"] != float64(1) || v2["changed"] != float64(1) || v2["deleted"] != float64(1) ||
		v2["source"] != VersionSourceEditor || v2["key_id"] != ownerID {
		t.Fatalf("version 2: %v", v2)
	}
	if _, has := v2["paths"]; has {
		t.Fatal("list form must not carry paths")
	}
	d := mustStatus(t, e.call("GET", "/v1/projects/"+pid+"/workspace/versions/2", owner, nil), 200, "detail")
	if p := d.json["paths"].([]any); len(p) != 3 || p[0].(map[string]any)["path"] != "one.txt" || p[0].(map[string]any)["op"] != "changed" {
		t.Fatalf("detail paths: %s", d.text)
	}

	// A restore is a version of its own.
	snap := mustStatus(t, e.call("POST", "/v1/projects/"+pid+"/snapshots", owner, Map{"label": "s"}), 201, "snapshot")
	mustStatus(t, commitTo(e, owner, pid, 2, Map{"path": "four.txt", "file_id": a}), 200, "v3")
	mustStatus(t, e.call("POST", "/v1/projects/"+pid+"/restore", owner, Map{"snapshot_id": snap.json["id"], "base_version": 3}), 200, "restore")
	r = mustStatus(t, e.call("GET", "/v1/projects/"+pid+"/workspace/versions?limit=1", owner, nil), 200, "limit")
	top := r.json["data"].([]any)
	if len(top) != 1 || top[0].(map[string]any)["source"] != VersionSourceRestore || top[0].(map[string]any)["deleted"] != float64(1) {
		t.Fatalf("restore entry: %s", r.text)
	}

	// Hostile input and access.
	for _, q := range []string{"?limit=0", "?limit=501", "?limit=abc", "?limit=-1"} {
		mustStatus(t, e.call("GET", "/v1/projects/"+pid+"/workspace/versions"+q, owner, nil), 400, q)
	}
	for _, n := range []string{"/0", "/-1", "/abc", "/99", "/99999999999999999999", "/1/x"} {
		mustStatus(t, e.call("GET", "/v1/projects/"+pid+"/workspace/versions"+n, owner, nil), 404, n)
	}
	mustStatus(t, e.call("GET", "/v1/projects/"+pid+"/workspace/versions", other, nil), 404, "non-member")
	mustStatus(t, e.call("POST", "/v1/projects/"+pid+"/workspace/versions", owner, Map{}), 404, "write method")
	mustStatus(t, e.call("GET", "/v1/projects/"+pid+"/workspace/versions", "", nil), 401, "no key")
}
