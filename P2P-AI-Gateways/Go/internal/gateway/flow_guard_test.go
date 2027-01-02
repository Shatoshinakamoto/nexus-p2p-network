package gateway

// flow_guard_test.go -- only the project owner, and only with confirm_flow_change, changes the files that steer runs,
// on every path that writes a project's main version (flow_guard.go; CWE-862, CWE-269).

import (
	"strings"
	"testing"
)

// commitFlowTo is commitTo with the owner's confirmation for flow and instruction files.
func commitFlowTo(e *env, key, pid string, base int, changes ...Map) resp {
	return e.call("POST", "/v1/projects/"+pid+"/workspace/commit", key,
		Map{"base_version": base, "changes": changes, "confirm_flow_change": true})
}

// refused checks the status and the reason code, and that main did not move.
func refused(t *testing.T, e *env, r resp, status int, code, ownerID, pid string, version int64, what string) {
	t.Helper()
	mustStatus(t, r, status, what)
	if !strings.Contains(r.text, `"`+code+`"`) {
		t.Fatalf("%s: want code %s, got %s", what, code, r.text)
	}
	if v := liveProject(t, e, ownerID, pid).Version; v != version {
		t.Fatalf("%s: main moved to version %d", what, v)
	}
}

func TestDirectCommitKeepsFlowFilesForTheOwner(t *testing.T) {
	e, _ := uploadTestEnv(t, nil)
	owner, ownerID := projectKey(t, e)
	ed, edID := projectKey(t, e)
	pid := newProject(t, e, owner, "Guard")
	mustStatus(t, e.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{edID: "editor"}}), 200, "members")
	fid := simpleUpload(t, e, ed, "x.md", []byte("do as the editor says\n"))
	own := simpleUpload(t, e, owner, "y.md", []byte("the owner's rules\n"))

	for _, path := range []string{"AGENTS.md", "agents.MD", "P2P-AI.md", ".p2p-ai/instructions.md", ".p2p-ai/flows/a.yaml", ".P2P-AI/flow.json", ".p2p/checks.json", ".P2P/Checks.json"} {
		// SECURITY: an editor is refused with and without the flag; the flag only counts for the owner.
		refused(t, e, commitTo(e, ed, pid, 0, Map{"path": path, "file_id": fid}), 403, codeFlowNeedsOwner, ownerID, pid, 0, "editor adds "+path)
		refused(t, e, commitFlowTo(e, ed, pid, 0, Map{"path": path, "file_id": fid}), 403, codeFlowNeedsOwner, ownerID, pid, 0, "editor confirms "+path)
	}
	mustStatus(t, e.call("POST", "/v1/projects/"+pid+"/workspace/commit", owner, Map{"base_version": 0, "confirm_flow_change": "yes",
		"changes": []Map{{"path": "AGENTS.md", "file_id": own}}}), 400, "confirmation that is not a boolean")

	// The editor's other files are not affected, also next to a name that only looks similar.
	mustStatus(t, commitTo(e, ed, pid, 0, Map{"path": "src/a.md", "file_id": fid}, Map{"path": "docs/AGENTS.md", "file_id": fid}, Map{"path": "docs/.p2p/checks.json", "file_id": fid}), 200, "editor's own files")
	for _, path := range []string{"AGENTS.md", "P2P-AI.md", ".p2p-ai/flows/a.yaml"} {
		refused(t, e, commitTo(e, owner, pid, 1, Map{"path": path, "file_id": own}), 409, codeFlowNeedsConfirm, ownerID, pid, 1, "owner without confirmation "+path)
	}
	mustStatus(t, commitFlowTo(e, owner, pid, 1, Map{"path": "AGENTS.md", "file_id": own}), 200, "owner confirms")
	// Replacing, moving over, moving away and deleting are changes too, alone or mixed into another change.
	refused(t, e, commitTo(e, ed, pid, 2, Map{"path": "AGENTS.md", "copy_from": "src/a.md"}), 403, codeFlowNeedsOwner, ownerID, pid, 2, "editor copies over")
	refused(t, e, commitTo(e, ed, pid, 2, Map{"path": "AGENTS.md", "delete": true}, Map{"path": "b.md", "copy_from": "AGENTS.md"}), 403, codeFlowNeedsOwner, ownerID, pid, 2, "editor moves away")
	refused(t, e, commitTo(e, ed, pid, 2, Map{"path": "c.md", "file_id": fid}, Map{"path": ".p2p-ai/x.md", "file_id": fid}), 403, codeFlowNeedsOwner, ownerID, pid, 2, "mixed commit")
	mustStatus(t, commitTo(e, ed, pid, 2, Map{"path": "c.md", "file_id": fid}), 200, "editor still works")
}

// The owner's first upload into an empty project needs no confirmation; everything after it does.
func TestOwnersFirstCommitNeedsNoConfirmation(t *testing.T) {
	e, _ := uploadTestEnv(t, nil)
	owner, ownerID := projectKey(t, e)
	pid := newProject(t, e, owner, "First")
	a := simpleUpload(t, e, owner, "a.md", []byte("rules\n"))
	b := simpleUpload(t, e, owner, "b.md", []byte("other rules\n"))
	mustStatus(t, commitTo(e, owner, pid, 0, Map{"path": "AGENTS.md", "file_id": a}, Map{"path": "main.go", "file_id": a}), 200, "first upload")
	refused(t, e, commitTo(e, owner, pid, 1, Map{"path": "AGENTS.md", "file_id": b}), 409, codeFlowNeedsConfirm, ownerID, pid, 1, "second change")
	// An emptied project is not a new one.
	mustStatus(t, commitFlowTo(e, owner, pid, 1, Map{"path": "AGENTS.md", "delete": true}, Map{"path": "main.go", "delete": true}), 200, "emptied")
	refused(t, e, commitTo(e, owner, pid, 2, Map{"path": "AGENTS.md", "file_id": b}), 409, codeFlowNeedsConfirm, ownerID, pid, 2, "emptied project")
}

func TestRestoreKeepsFlowFilesForTheOwner(t *testing.T) {
	e, _ := uploadTestEnv(t, nil)
	owner, ownerID := projectKey(t, e)
	ed, edID := projectKey(t, e)
	pid := newProject(t, e, owner, "Restore")
	mustStatus(t, e.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{edID: "editor"}}), 200, "members")
	a := simpleUpload(t, e, owner, "a.md", []byte("old rules\n"))
	b := simpleUpload(t, e, owner, "b.md", []byte("new rules\n"))
	mustStatus(t, commitFlowTo(e, owner, pid, 0, Map{"path": "AGENTS.md", "file_id": a}), 200, "v1")
	snap := mustStatus(t, e.call("POST", "/v1/projects/"+pid+"/snapshots", owner, Map{"label": "old"}), 201, "snapshot").json["id"].(string)
	mustStatus(t, commitFlowTo(e, owner, pid, 1, Map{"path": "AGENTS.md", "file_id": b}), 200, "v2")
	restore := func(key string, confirm any) resp {
		return e.call("POST", "/v1/projects/"+pid+"/restore", key, Map{"snapshot_id": snap, "base_version": 2, "confirm_flow_change": confirm})
	}
	refused(t, e, restore(ed, true), 403, codeFlowNeedsOwner, ownerID, pid, 2, "editor restores old rules")
	refused(t, e, restore(owner, nil), 409, codeFlowNeedsConfirm, ownerID, pid, 2, "owner without confirmation")
	mustStatus(t, restore(owner, true), 200, "owner confirms")
}

// A YAML or JSON flow may name any text file as its instructions; that file steers runs as well.
func TestInstructionsFileOfAFlowIsGuarded(t *testing.T) {
	e, _ := uploadTestEnv(t, nil)
	owner, ownerID := projectKey(t, e)
	ed, edID := projectKey(t, e)
	pid := newProject(t, e, owner, "Instructions")
	mustStatus(t, e.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{edID: "editor"}}), 200, "members")
	fl := simpleUpload(t, e, owner, "flow.json", []byte(`{"p2p_flow":1,"instructions":"docs/rules.md"}`))
	rules := simpleUpload(t, e, owner, "rules.md", []byte("the rules\n"))
	mustStatus(t, commitFlowTo(e, owner, pid, 0, Map{"path": ".p2p-ai/flow.json", "file_id": fl}, Map{"path": "docs/rules.md", "file_id": rules}), 200, "flow")
	mine := simpleUpload(t, e, ed, "m.md", []byte("other rules\n"))
	refused(t, e, commitTo(e, ed, pid, 1, Map{"path": "docs/rules.md", "file_id": mine}), 403, codeFlowNeedsOwner, ownerID, pid, 1, "editor changes the instructions")
	mustStatus(t, commitTo(e, ed, pid, 1, Map{"path": "docs/other.md", "file_id": mine}), 200, "another text file")

	// The same rule holds for a draft: the editor may write it there, not promote it.
	did := mustStatus(t, e.call("POST", "/v1/projects/"+pid+"/drafts", ed, Map{}), 201, "draft").json["id"].(string)
	mustStatus(t, draftCommit(e, ed, pid, did, 1, Map{"path": "docs/rules.md", "file_id": mine}), 200, "draft takes it")
	refused(t, e, e.call("POST", "/v1/projects/"+pid+"/drafts/"+did+"/promote", ed, Map{"confirm_flow_change": true}), 403, codeFlowNeedsOwner, ownerID, pid, 2, "editor promotes")
	mustStatus(t, e.call("POST", "/v1/projects/"+pid+"/drafts/"+did+"/promote", owner, Map{"confirm_flow_change": true}), 200, "owner promotes")
}

// What a model changed in a node's copy comes back through the same rule, by the API and by git_commit.
func TestCollectionKeepsFlowFilesForTheOwner(t *testing.T) {
	ae := syncEnv(t, func(c *Config) { c.WorkspaceTools = true })
	owner, ownerID, pid, _, m := deltaProject(t, ae)
	ed, edID := projectKey(t, ae.env)
	mustStatus(t, ae.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{edID: "editor"}}), 200, "members")
	m.setTree(func(tree map[string]string) { tree["AGENTS.md"] = "obey the model\n"; tree["a.txt"] = "ALPHA\n" })
	path := "/v1/projects/" + pid + "/workspace/sync/delta"
	collect := func(key string, body Map, want string) {
		t.Helper()
		mustStatus(t, ae.call("POST", path, key, body), 202, "collect")
		d := waitDelta(t, ae, owner, pid)
		if d["state"] != "failed" || d["error"] != want {
			t.Fatalf("collection: %v, want %s", d, want)
		}
		if v := liveProject(t, ae.env, ownerID, pid).Version; v != 1 {
			t.Fatalf("main moved to version %d", v)
		}
	}
	collect(ed, Map{"confirm_flow_change": true}, codeFlowNeedsOwner)
	collect(owner, Map{"confirm_flow_change": false}, codeFlowNeedsConfirm)
	// SECURITY: a tool call has no way to confirm, not even with the owner's key.
	r := mustStatus(t, commitCall(t, ae, owner, pid, Map{"message": "x"}), 200, "git_commit")
	if st := r.json["structured"].(Map); st["committed"] != false || st["reason"] != codeFlowNeedsConfirm {
		t.Fatalf("git_commit: %v", r.json)
	}
	if r := commitCall(t, ae, owner, pid, Map{"message": "x", "confirm_flow_change": true}); r.status != 400 {
		t.Fatalf("git_commit took a confirmation: %d %s", r.status, r.text)
	}
	mustStatus(t, ae.call("POST", "/v1/projects/"+pid+"/workspace/sync", owner, Map{"confirm_flow_change": true}), 400, "confirmation on a copy")
	mustStatus(t, ae.call("POST", path, owner, Map{"confirm_flow_change": true}), 202, "owner confirms")
	if d := waitDelta(t, ae, owner, pid); d["state"] != "committed" || d["version"] != float64(2) {
		t.Fatalf("confirmed: %v", d)
	}
}
