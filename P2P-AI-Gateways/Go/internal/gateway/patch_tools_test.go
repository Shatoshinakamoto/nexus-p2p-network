package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"testing"
)

// patchNode is a fake node that holds files and answers read_file, write_file and delete_path like the toolkit:
// preconditions (expected_sha256, must_not_exist) are enforced, and every write is recorded.
type patchNode struct {
	files  map[string]string
	writes []string        // "write path" / "delete path", in order
	refuse map[string]bool // paths whose write is refused
}

func (n *patchNode) reply(body Map) Map {
	args := body["arguments"].(Map)
	path, _ := args["path"].(string)
	res := Map{"ok": true, "workspace_id": body["workspace_id"], "tool": body["tool"], "is_error": false, "untrusted": true}
	fail := func(code string) Map {
		res["is_error"], res["structured"] = true, Map{"error": Map{"code": code, "message": "refused"}}
		return res
	}
	cur, exists := n.files[path]
	switch body["tool"] {
	case "read_file":
		if !exists {
			return fail("not_found")
		}
		res["structured"] = Map{"path": path, "text": cur, "eof": true}
	case "write_file":
		sum := sha256.Sum256([]byte(cur))
		want, pinned := args["expected_sha256"].(string)
		switch {
		case n.refuse[path]:
			return fail("failed_precondition")
		case args["must_not_exist"] == true && exists:
			return fail("already_exists")
		case pinned && (!exists || want != hex.EncodeToString(sum[:])):
			return fail("failed_precondition")
		}
		n.files[path] = args["text"].(string)
		n.writes = append(n.writes, "write "+path)
		res["structured"] = Map{"path": path, "bytes": float64(len(n.files[path])), "sha256": "x"}
	case "delete_path":
		if !exists {
			return fail("not_found")
		}
		delete(n.files, path)
		n.writes = append(n.writes, "delete "+path)
		res["structured"] = Map{"path": path}
	}
	return res
}

func patchErrCode(r resp) string {
	st, _ := r.json["structured"].(map[string]any)
	e, _ := st["error"].(map[string]any)
	code, _ := e["code"].(string)
	return code
}

// TestApplyPatch drives apply_patch through the tool route against a fake node: several files in one call, a new
// file, a deleted file, a dry run that writes nothing, and failures that leave every file as it was.
func TestApplyPatch(t *testing.T) {
	ae := toolsEnv(t, nil)
	_, tn := newToolNode(t, ae, toolCaps(false))
	owner, viewer, pid := copiedProject(t, ae)
	n := &patchNode{files: map[string]string{
		"calc.py":      "def add(a, b):\n    return a - b\n\n\ndef sub(a, b):\n    return a - b\n",
		"test_calc.py": "from calc import add\n\n\ndef test_add():\n    assert add(1, 2) == 4\n",
		"old.txt":      "gone\n",
	}}
	tn.reply = n.reply
	call := func(key string, args Map) resp {
		return ae.call("POST", toolPath(pid, "apply_patch"), key, Map{"arguments": args})
	}
	patch := "diff --git a/calc.py b/calc.py\nindex 111..222 100644\n" +
		"--- a/calc.py\n+++ b/calc.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a - b\n+    return a + b\n" +
		"--- a/test_calc.py\n+++ b/test_calc.py\n@@ -90,2 +90,2 @@\n def test_add():\n-    assert add(1, 2) == 4\n+    assert add(1, 2) == 3\n" +
		"--- /dev/null\n+++ b/docs/notes.md\n@@ -0,0 +1,2 @@\n+# Notes\n+add was wrong\n" +
		"--- a/old.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n"
	// SECURITY: a write tool: a viewer may not call it, not even as a dry run.
	if r := call(viewer, Map{"patch": patch, "dry_run": true}); r.status != 403 {
		t.Fatalf("viewer: %d %s", r.status, r.text)
	}
	// A dry run reports what would change and writes nothing.
	r := mustStatus(t, call(owner, Map{"patch": patch, "dry_run": true}), 200, "dry run")
	st := r.json["structured"].(map[string]any)
	if r.json["is_error"] != false || st["dry_run"] != true || st["would_apply"] != true || len(st["files"].([]any)) != 4 || len(n.writes) != 0 {
		t.Fatalf("dry run: %s (writes %v)", r.text, n.writes)
	}
	// The real call: the wrong line numbers of the second file do not matter, the hunk is placed by its content.
	r = mustStatus(t, call(owner, Map{"patch": patch}), 200, "apply")
	st = r.json["structured"].(map[string]any)
	if r.json["is_error"] != false || st["applied"] != true || st["added"] != float64(4) || st["removed"] != float64(3) {
		t.Fatalf("apply: %s", r.text)
	}
	if !strings.Contains(n.files["calc.py"], "def add(a, b):\n    return a + b\n") || !strings.Contains(n.files["calc.py"], "def sub(a, b):\n    return a - b\n") ||
		!strings.HasSuffix(n.files["test_calc.py"], "== 3\n") || n.files["docs/notes.md"] != "# Notes\nadd was wrong\n" {
		t.Fatalf("files after the patch: %q", n.files)
	}
	if _, still := n.files["old.txt"]; still {
		t.Fatal("old.txt must be deleted")
	}
	first := st["files"].([]any)[0].(map[string]any)
	if first["path"] != "calc.py" || first["action"] != "modify" || first["added"] != float64(1) || first["removed"] != float64(1) {
		t.Fatalf("file report: %v", first)
	}

	// A hunk that does not fit: nothing is written, and the answer says where it stops fitting.
	n.writes = nil
	before := n.files["calc.py"]
	bad := "--- a/test_calc.py\n+++ b/test_calc.py\n@@\n-    assert add(1, 2) == 3\n+    assert add(1, 2) == 3  # ok\n" +
		"--- a/calc.py\n+++ b/calc.py\n@@ -5,2 +5,2 @@\n def sub(a, b):\n-    return a * b\n+    return b - a\n"
	r = mustStatus(t, call(owner, Map{"patch": bad}), 200, "bad hunk")
	msg := r.json["structured"].(map[string]any)["error"].(map[string]any)["message"].(string)
	if patchErrCode(r) != "hunk_failed" || len(n.writes) != 0 || n.files["calc.py"] != before ||
		!strings.Contains(msg, "hunk 1 of calc.py") || !strings.Contains(msg, "fit at line 5") || !strings.Contains(msg, "return a - b") {
		t.Fatalf("bad hunk: %s (writes %v)", r.text, n.writes)
	}
	// A refused write in the middle puts the earlier files back.
	n.refuse = map[string]bool{"calc.py": true}
	testBefore := n.files["test_calc.py"]
	two := "--- a/test_calc.py\n+++ b/test_calc.py\n@@\n-    assert add(1, 2) == 3\n+    assert add(2, 2) == 4\n" +
		"--- a/calc.py\n+++ b/calc.py\n@@\n def sub(a, b):\n-    return a - b\n+    return a + -b\n"
	r = mustStatus(t, call(owner, Map{"patch": two}), 200, "refused write")
	if patchErrCode(r) != "write_failed" || n.files["test_calc.py"] != testBefore || n.files["calc.py"] != before {
		t.Fatalf("refused write must leave the files as they were: %s", r.text)
	}
	if got := strings.Join(n.writes, ","); got != "write test_calc.py,write test_calc.py" {
		t.Fatalf("writes = %s (want the write and its undo)", got)
	}
	n.refuse = nil
	// Other refusals: a new file that exists, a patch that changes nothing, a broken JSON file, an invalid patch.
	for name, c := range map[string]struct{ patch, code string }{
		"exists":     {"--- /dev/null\n+++ b/calc.py\n@@ -0,0 +1 @@\n+x\n", "file_exists"},
		"missing":    {"--- a/nope.py\n+++ b/nope.py\n@@\n-a\n+b\n", "read_failed"},
		"no change":  {"--- a/calc.py\n+++ b/calc.py\n@@\n def sub(a, b):\n", "no_changes"},
		"not a diff": {"please change add to use plus", "invalid_patch"},
		"rename":     {"--- a/calc.py\n+++ b/calc2.py\n@@\n-a\n+b\n", "invalid_patch"},
		"traversal":  {"--- a/../secret\n+++ b/../secret\n@@\n-a\n+b\n", "invalid_patch"},
		"absolute":   {"--- /etc/passwd\n+++ /etc/passwd\n@@\n-a\n+b\n", "invalid_patch"},
	} {
		n.writes = nil
		r := mustStatus(t, call(owner, Map{"patch": c.patch}), 200, name)
		if r.json["is_error"] != true || patchErrCode(r) != c.code || len(n.writes) != 0 {
			t.Fatalf("%s: want %s, got %s (writes %v)", name, c.code, r.text, n.writes)
		}
	}
	n.files["cfg.json"] = "{\"a\": 1}\n"
	r = mustStatus(t, call(owner, Map{"patch": "--- a/cfg.json\n+++ b/cfg.json\n@@\n-{\"a\": 1}\n+{\"a\": 1\n"}), 200, "json")
	if patchErrCode(r) != "edit_breaks_syntax" || n.files["cfg.json"] != "{\"a\": 1}\n" {
		t.Fatalf("a patch that breaks JSON must be refused: %s", r.text)
	}
}

// TestParsePatch covers the reader: what it accepts, what it skips and what it refuses.
func TestParsePatch(t *testing.T) {
	files, msg := parsePatch("```diff\n--- a/x.py\t2026-01-01\n+++ b/x.py\t2026-01-02\n@@ -3,2 +3,3 @@ def f():\n a\n\n+b\n\\ No newline at end of file\n```\n")
	if msg != "" || len(files) != 1 || files[0].Path() != "x.py" || files[0].Action() != "modify" || len(files[0].Hunks) != 1 {
		t.Fatalf("fenced patch: %q %+v", msg, files)
	}
	h := files[0].Hunks[0]
	if h.OldStart != 3 || h.OldCount != 2 || len(h.Lines) != 3 || h.Lines[1].Kind != ' ' || h.Lines[1].Text != "" || !h.NoEOLNew || h.NoEOLOld {
		t.Fatalf("hunk: %+v", h)
	}
	// Without git prefixes the names are taken as they are; a folder named "a" is not cut off on one side only.
	if files, msg = parsePatch("--- a/x\n+++ a/x\n@@\n-1\n+2\n"); msg != "" || files[0].Path() != "a/x" {
		t.Fatalf("no prefixes: %q %+v", msg, files)
	}
	// A section without @@ and with empty lines between files.
	files, msg = parsePatch("--- a/one\n+++ b/one\n-1\n+2\n\n--- a/two\n+++ b/two\n@@\n-3\n+4\n")
	if msg != "" || len(files) != 2 || len(files[0].Hunks) != 1 || len(files[0].Hunks[0].Lines) != 2 {
		t.Fatalf("two files: %q %+v", msg, files)
	}
	var many strings.Builder
	for i := 0; i < patchMaxFiles+1; i++ {
		many.WriteString("--- a/f" + itoa(i) + "\n+++ b/f" + itoa(i) + "\n@@\n-a\n+b\n")
	}
	for name, p := range map[string]string{
		"too many files": many.String(),
		"twice":          "--- a/x\n+++ b/x\n@@\n-1\n+2\n--- a/x\n+++ b/x\n@@\n-3\n+4\n",
		"binary":         "--- a/x\n+++ b/x\nBinary files a/x and b/x differ\n",
		"junk in hunk":   "--- a/x\n+++ b/x\n@@\n-1\nthis is prose\n",
		"both null":      "--- /dev/null\n+++ /dev/null\n@@\n+1\n",
		"reserved":       "--- a/.p2p-tmp-x\n+++ b/.p2p-tmp-x\n@@\n-1\n+2\n",
		"empty":          "\n\n",
	} {
		if _, msg := parsePatch(p); msg == "" {
			t.Errorf("%s: must be refused", name)
		}
	}
}

// TestApplyPatchFile covers how hunks are placed and how the file's own form is kept.
func TestApplyPatchFile(t *testing.T) {
	apply := func(patch, content string) (string, string) {
		t.Helper()
		files, msg := parsePatch(patch)
		if msg != "" {
			t.Fatalf("parse: %s", msg)
		}
		out, _, _, problem := applyPatchFile(&files[0], content)
		return out, problem
	}
	// Several places fit: the header's line number picks the nearest one; without a number the hunk is refused.
	twice := "x = 1\ny = 2\nx = 1\ny = 2\n"
	if out, p := apply("--- a/f\n+++ b/f\n@@ -3,2 +3,2 @@\n x = 1\n-y = 2\n+y = 3\n", twice); p != "" || out != "x = 1\ny = 2\nx = 1\ny = 3\n" {
		t.Fatalf("nearest: %q %q", out, p)
	}
	if _, p := apply("--- a/f\n+++ b/f\n@@\n x = 1\n-y = 2\n+y = 3\n", twice); !strings.Contains(p, "2 places") {
		t.Fatalf("ambiguous: %q", p)
	}
	// Trailing white space in the patch's context does not block the hunk, and the file's own line is kept.
	if out, p := apply("--- a/f\n+++ b/f\n@@\n keep\n-old\n+new\n", "keep  \t\nold\n"); p != "" || out != "keep  \t\nnew\n" {
		t.Fatalf("loose context: %q %q", out, p)
	}
	// CRLF files stay CRLF; a file without a last line ending keeps that.
	if out, p := apply("--- a/f\n+++ b/f\n@@\n a\n-b\n+c\n", "a\r\nb\r\n"); p != "" || out != "a\r\nc\r\n" {
		t.Fatalf("crlf: %q %q", out, p)
	}
	if out, p := apply("--- a/f\n+++ b/f\n@@\n a\n-b\n+c\n", "a\nb"); p != "" || out != "a\nc" {
		t.Fatalf("no final newline: %q %q", out, p)
	}
	if out, p := apply("--- a/f\n+++ b/f\n@@\n a\n-b\n\\ No newline at end of file\n+c\n", "a\nb"); p != "" || out != "a\nc\n" {
		t.Fatalf("newline added: %q %q", out, p)
	}
	// Only added lines: "-N,0" puts them after line N, and without numbers or context the hunk is refused.
	if out, p := apply("--- a/f\n+++ b/f\n@@ -1,0 +2 @@\n+b\n", "a\nc\n"); p != "" || out != "a\nb\nc\n" {
		t.Fatalf("insert: %q %q", out, p)
	}
	if _, p := apply("--- a/f\n+++ b/f\n@@\n+b\n", "a\nc\n"); p == "" {
		t.Fatal("an insert without a place must be refused")
	}
	// Two hunks in file order; the second is searched after the first.
	if out, p := apply("--- a/f\n+++ b/f\n@@\n-a\n+A\n@@\n-c\n+C\n", "a\nb\nc\n"); p != "" || out != "A\nb\nC\n" {
		t.Fatalf("two hunks: %q %q", out, p)
	}
	if _, p := apply("--- a/f\n+++ b/f\n@@\n-c\n+C\n@@\n-a\n+A\n", "a\nb\nc\n"); !strings.Contains(p, "hunk 2") || !strings.Contains(p, "order of the file") {
		t.Fatalf("wrong order: %q", p)
	}
}

// TestPatchDryRunRule: only apply_patch with the JSON value true is a dry run (it is the rule that skips the approval).
func TestPatchDryRunRule(t *testing.T) {
	ap, rep := workspaceTools["apply_patch"], workspaceTools["replace_in_file"]
	if !patchDryRun(ap, Map{"dry_run": true}) {
		t.Fatal("dry_run true is a dry run")
	}
	for _, args := range []Map{{}, {"dry_run": false}, {"dry_run": "true"}, {"dry_run": float64(1)}, {"dry_run": nil}} {
		if patchDryRun(ap, args) {
			t.Fatalf("%v must not count as a dry run", args)
		}
	}
	if patchDryRun(rep, Map{"dry_run": true}) || !toolNeedsApproval(ap) || toolAccessClass(ap) != "write" {
		t.Fatal("only apply_patch has a dry run, and it is a write tool")
	}
	needs := append([]string{}, gatewayToolNeeds["apply_patch"]...)
	sort.Strings(needs)
	if strings.Join(needs, ",") != "delete_path,read_file,write_file" {
		t.Fatalf("needs = %v", needs)
	}
}

// TestAutoApproveGuardPatch: Auto-approve holds a patch that touches a protected path, carries a credential, or
// cannot be read (SECURITY: the paths of a patch are inside its text).
func TestAutoApproveGuardPatch(t *testing.T) {
	ok := "--- a/src/calc.py\n+++ b/src/calc.py\n@@\n-a\n+b\n"
	if why := autoApproveGuard("apply_patch", Map{"patch": ok}); why != "" {
		t.Fatalf("an ordinary patch may be approved: %s", why)
	}
	for name, p := range map[string]string{
		"ci":         ok + "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@\n-a\n+b\n",
		"new env":    "--- /dev/null\n+++ b/.env\n@@ -0,0 +1 @@\n+A=1\n",
		"deleted":    "--- a/deploy/cosign.key\n+++ /dev/null\n@@\n-x\n",
		"credential": "--- a/src/calc.py\n+++ b/src/calc.py\n@@\n-a\n+KEY = \"AKIAABCDEFGHIJKLMNOP\"\n",
		"unreadable": "change calc.py please",
	} {
		if autoApproveGuard("apply_patch", Map{"patch": p}) == "" {
			t.Errorf("%s: must be held for a person", name)
		}
	}
}

// TestAgentRunApplyPatch: in an agent run a dry run and a patch that does not fit are answered without asking the
// owner; a patch that fits waits for the approval and is written only after it.
func TestAgentRunApplyPatch(t *testing.T) {
	ae := agentEnv(t, nil)
	f, tn := newToolNode(t, ae, toolCaps(false))
	owner, _, pid := copiedProject(t, ae)
	n := &patchNode{files: map[string]string{"calc.py": "def add(a, b):\n    return a - b\n"}}
	tn.reply = n.reply
	good := "--- a/calc.py\n+++ b/calc.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a - b\n+    return a + b\n"
	bad := "--- a/calc.py\n+++ b/calc.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a * b\n+    return a + b\n"
	newScript(f, callTools(toolCallOf("apply_patch", Map{"patch": good, "dry_run": true})), func(b Map) []Map {
		c := toolMessage(t, b)
		if st, _ := c["result"].(map[string]any); c["is_error"] != false || st["would_apply"] != true || len(n.writes) != 0 {
			t.Errorf("dry run result: %v (writes %v)", c, n.writes)
		}
		return callTools(toolCallOf("apply_patch", Map{"patch": bad}))(b)
	}, func(b Map) []Map {
		c := toolMessage(t, b)
		st, _ := c["result"].(map[string]any)
		if c["is_error"] != true || toolErrCode(st) != "hunk_failed" || len(n.writes) != 0 {
			t.Errorf("a patch that does not fit: %v (writes %v)", c, n.writes)
		}
		return callTools(toolCallOf("apply_patch", Map{"patch": good}))(b)
	}, func(b Map) []Map {
		c := toolMessage(t, b)
		if st, _ := c["result"].(map[string]any); c["is_error"] != false || st["applied"] != true {
			t.Errorf("applied result: %v", c)
		}
		return answer("fixed")
	})
	id := startRun(t, ae, owner, runBody(pid, "apply_patch"))
	// The only approval the owner ever sees is the patch that fits.
	a := pendingOf(t, ae, owner, id)
	if args, _ := a["arguments"].(map[string]any); a["tool"] != "apply_patch" || a["access"] != "write" || args["patch"] != good {
		t.Fatalf("approval: %v", a)
	}
	if len(n.writes) != 0 {
		t.Fatalf("written before the decision: %v", n.writes)
	}
	mustStatus(t, decide(ae, owner, id, Map{"approval_id": a["id"], "decision": "approve", "arguments_sha256": a["arguments_sha256"]}), 200, "approve")
	run := waitRun(t, ae, owner, id)
	if run["state"] != agentCompleted || n.files["calc.py"] != "def add(a, b):\n    return a + b\n" {
		t.Fatalf("run: %v (file %q)", run, n.files["calc.py"])
	}
	// Only the applied patch counts as a change of the run (Autopilot reads the number): not the dry run, not the refusal.
	ae.gw.agents.mu.Lock()
	writes := ae.gw.agents.runs[id].Writes
	ae.gw.agents.mu.Unlock()
	if writes != 1 {
		t.Fatalf("writes = %d, want 1", writes)
	}
}

// TestEditLintGate: after an edit wrote a file, the checker for its type runs in the sandbox and the findings of
// that file come back with the edit; the gate is off without GATEWAY_EXEC for the key or with GATEWAY_EDIT_LINT=false.
func TestEditLintGate(t *testing.T) {
	ae, _, sn, owner, _, pid := sandboxToolsSetup(t, "all", workspaceRecord())
	n := &patchNode{files: map[string]string{"calc.py": "def add(a, b):\n    return a - b\n", "notes.txt": "a\n"}}
	sn.tn.reply = n.reply
	sn.set(func(body Map) Map {
		return honestToolAnswer(body, "calc.py:2:12: error: invalid syntax\nother.py:1:1: error: not this file\ncalc.py:1:1: warning: odd\n"+
			"SUMMARY checker=python files=1 findings=3 truncated=false missing=-\n", sn.manifest)
	})
	edit := func(tool string, args Map) map[string]any {
		t.Helper()
		r := mustStatus(t, ae.call("POST", toolPath(pid, tool), owner, Map{"arguments": args}), 200, tool)
		if r.json["is_error"] != false {
			t.Fatalf("%s: %s", tool, r.text)
		}
		return r.json["structured"].(map[string]any)
	}
	st := edit("replace_in_file", Map{"path": "calc.py", "old_text": "a - b", "new_text": "a +"})
	d, _ := st["diagnostics"].(map[string]any)
	if d == nil || d["errors"] != float64(1) || d["warnings"] != float64(1) || len(d["findings"].([]any)) != 2 || d["note"] == nil {
		t.Fatalf("diagnostics of the edit: %v", st)
	}
	if first := d["findings"].([]any)[0].(map[string]any); first["severity"] != "error" || first["line"] != float64(2) || first["file"] != "calc.py" {
		t.Fatalf("errors come first: %v", d["findings"])
	}
	// SECURITY: the gate runs the fixed read-only checker on the edited file, nothing chosen by the caller.
	if argv := toolArgv(sn.last()); sn.count() != 1 || argv[0] != "python3" || argv[len(argv)-2] != "python" || argv[len(argv)-1] != "calc.py" {
		t.Fatalf("checker job: %v (%d jobs)", toolArgv(sn.last()), sn.count())
	}
	// apply_patch reports the same way; a file type without a checker starts no job.
	st = edit("apply_patch", Map{"patch": "--- a/calc.py\n+++ b/calc.py\n@@\n-    return a +\n+    return a + b\n--- a/notes.txt\n+++ b/notes.txt\n@@\n-a\n+b\n"})
	if d, _ = st["diagnostics"].(map[string]any); d == nil || len(d["checked"].([]any)) != 1 || sn.count() != 2 {
		t.Fatalf("diagnostics of the patch: %v (%d jobs)", st, sn.count())
	}
	if st = edit("replace_in_file", Map{"path": "notes.txt", "old_text": "b", "new_text": "c"}); st["diagnostics"] != nil || sn.count() != 2 {
		t.Fatalf("a text file has no checker: %v", st)
	}
	// A checker the image lacks, or a job that fails: the edit is answered without the field.
	sn.set(func(body Map) Map {
		return honestToolAnswer(body, "SUMMARY checker=python files=0 findings=0 truncated=false missing=node\n", sn.manifest)
	})
	if st = edit("replace_in_file", Map{"path": "calc.py", "old_text": "a + b", "new_text": "b + a"}); st["diagnostics"] != nil {
		t.Fatalf("a missing checker must not report a clean file: %v", st)
	}
	// The switch.
	ae.gw.Cfg.EditLint = false
	jobs := sn.count()
	if st = edit("replace_in_file", Map{"path": "calc.py", "old_text": "b + a", "new_text": "a + b"}); st["diagnostics"] != nil || sn.count() != jobs {
		t.Fatalf("GATEWAY_EDIT_LINT=false: %v", st)
	}
}

// TestEditLintNeedsExec: without GATEWAY_EXEC for the key the gate starts no job (SECURITY: same policy as diagnostics).
func TestEditLintNeedsExec(t *testing.T) {
	ae, _, sn, owner, _, pid := sandboxToolsSetup(t, "off", workspaceRecord())
	n := &patchNode{files: map[string]string{"calc.py": "x = 1\n"}}
	sn.tn.reply = n.reply
	r := mustStatus(t, ae.call("POST", toolPath(pid, "replace_in_file"), owner, Map{"arguments": Map{"path": "calc.py", "old_text": "1", "new_text": "2"}}), 200, "edit")
	if st := r.json["structured"].(map[string]any); r.json["is_error"] != false || st["diagnostics"] != nil || sn.count() != 0 {
		t.Fatalf("no exec, no checker job: %s (%d jobs)", r.text, sn.count())
	}
}
