// patch_tools.go -- `apply_patch` of the "edit" gateway toolkit: a unified diff over several files, applied whole or
// not at all, with a dry run (docs/features/edit-toolkit.md; plan docs/features/tool-capability-plan.md, section 6,
// item 3; asked for by the Autopilot thread).
//
// Purpose: one change often touches several files (a function and its test, a caller and a callee). With
// replace_in_file that is several calls and several approvals, and a failure in the middle leaves the project half
// changed. apply_patch takes the whole change as one unified diff (the format `git diff` and `diff -u` print), checks
// every hunk against the files first, and writes only when all of them fit.
//
// How it works:
//  1. parsePatch reads the diff into files and hunks. It is strict about structure and tolerant about the numbers:
//     small models get the line numbers and counts of `@@ -a,b +c,d @@` wrong, so a hunk is placed by its content
//     (the lines marked with a space or `-` must appear in the file, in order, as one block); the numbers only choose
//     between several places where the block fits.
//  2. Every file is read from the node copy (read_file) and the hunks are applied in memory. A hunk that does not
//     fit, a Go or JSON file whose syntax the patch would break, a file that would grow past the limit: the call
//     answers with the file, the hunk and what the file has there, and nothing is written.
//  3. Unless dry_run is true, the files are written one after the other, each pinned to the SHA-256 that was read
//     (write_file expected_sha256, must_not_exist for a new file). If a write is refused, the files written before
//     it are put back, and the answer says whether that worked.
//
// Inputs / trust boundary: the patch comes from a model or a client (untrusted). The paths inside it are checked
// here with the same rule the tool route applies to path arguments (validToolPath), and again by the node
// (checkRel). The inner read_file, write_file and delete_path calls run as the same key, trust level and deadline.
//
// SECURITY controls:
//   - Write tool: editor role; in agent runs the run's owner approves the exact patch (OWASP LLM06, NIST AC-3,
//     AC-6). A dry run reads only: it needs no approval (patchDryRun, the same test in the handler and in the run).
//   - Paths: allow-list check of every path in the patch, no absolute path, no "..", no reserved prefix (CWE-22).
//   - Bounded (CWE-400, CWE-770): patch of at most 64 KB, 10 files, 100 hunks, files of at most 256 KB.
//   - Preconditions (CWE-367): every write is pinned to the content the hunks were checked against.
//   - No shell and no `patch` program: the diff is parsed and applied in process (CWE-78).
//   - Text shown back (a line of the file where a hunk does not fit) is cut to 120 bytes and is part of a result the
//     caller is allowed to read anyway (the caller has the editor role); it is marked untrusted like every result.
//
// Limits (documented): text files only, no renames, no mode changes, no binary patches. "Whole or not at all" is
// done by checking first and putting back on a failed write; the node has no transaction over several files, so a
// node that stops between two writes can leave some files written. The answer names them.
//
// Dependencies: Go standard library only.
package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode/utf8"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/agent"
)

const (
	patchMaxFiles = agent.PatchMaxFiles
	patchMaxHunks = agent.PatchMaxHunks
	patchEchoMax  = agent.PatchEchoMax
)

type (
	patchLine = agent.PatchLine
	patchHunk = agent.PatchHunk
	patchFile = agent.PatchFile
)

func parsePatch(patch string) ([]patchFile, string) {
	return agent.ParsePatch(patch, validToolPath)
}

func locateHunk(lines []string, from int, h *patchHunk) (int, string) {
	return agent.LocateHunk(lines, from, h)
}

// applyPatchFile applies the hunks of f to content (the file's text, "" for a new file) and returns the new text
// and the numbers of added and removed lines, or a message naming the hunk at fault.
//
// Unchanged lines keep the file's own text (a context line that matched only loosely does not rewrite the file),
// CRLF files stay CRLF, and the file keeps its last-line ending unless the patch says otherwise.
func applyPatchFile(f *patchFile, content string) (string, int, int, string) {
	crlf := strings.Contains(content, "\r\n") && strings.Count(content, "\r\n") == strings.Count(content, "\n")
	if crlf {
		content = strings.ReplaceAll(content, "\r\n", "\n")
	}
	endsNL := content == "" || strings.HasSuffix(content, "\n")
	var lines []string
	if content != "" {
		lines = strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	}
	out := make([]string, 0, len(lines)+16)
	cursor, added, removed := 0, 0, 0
	for hi := range f.Hunks {
		h := &f.Hunks[hi]
		at, msg := locateHunk(lines, cursor, h)
		if msg != "" {
			return "", 0, 0, "hunk " + itoa(hi+1) + " of " + f.Path() + ": " + msg
		}
		out = append(out, lines[cursor:at]...)
		j := at
		for _, l := range h.Lines {
			switch l.Kind {
			case ' ':
				out = append(out, lines[j]) // the file's own text
				j++
			case '-':
				j++
				removed++
			case '+':
				out = append(out, l.Text)
				added++
			}
		}
		cursor = j
		// The ending of the last line changes only when the hunk reaches the end of the file and says so.
		if cursor == len(lines) {
			switch {
			case h.NoEOLNew:
				endsNL = false
			case h.NoEOLOld:
				endsNL = true
			}
		}
	}
	out = append(out, lines[cursor:]...)
	text := strings.Join(out, "\n")
	if len(out) > 0 && endsNL {
		text += "\n"
	}
	if crlf {
		text = strings.ReplaceAll(text, "\n", "\r\n")
	}
	return text, added, removed, ""
}

// patchDryRun reports whether an apply_patch call only checks the patch. SECURITY: the one test used by the handler
// (which then writes nothing) and by agent runs (which then ask for no approval): only the JSON value true counts.
func patchDryRun(t workspaceTool, args Map) bool {
	dry, isBool := args["dry_run"].(bool)
	return t.Name == "apply_patch" && isBool && dry
}

// patchPlan is one file of a checked patch: what was read and what would be written.
type patchPlan struct {
	file           *patchFile
	before, after  string
	added, removed int
}

// editApplyPatch runs apply_patch {patch, dry_run?}. See the file header for the contract and controls.
func editApplyPatch(g *Gateway, c *toolCall) (Map, bool, *apiErr) {
	patch, _ := c.args["patch"].(string)
	// SECURITY: the argument shape again (the schema check ran already; defence in depth, CWE-20).
	if strings.TrimSpace(patch) == "" || len(patch) > editMaxTextBytes || !utf8.ValidString(patch) || strings.IndexByte(patch, 0) >= 0 {
		return editErr("invalid_argument", "patch must be a unified diff as UTF-8 text of at most 64 KB")
	}
	files, msg := parsePatch(patch)
	if msg != "" {
		return editErr("invalid_patch", msg)
	}
	sub := editSub(g, c, "apply_patch")
	// Step 1: read every file and apply the hunks in memory. Nothing is written in this loop.
	plans := make([]patchPlan, 0, len(files))
	changed := false
	for i := range files {
		f := &files[i]
		p := patchPlan{file: f}
		got, e := sub("read_file", Map{"path": f.Path(), "length": editMaxFileBytes})
		switch {
		case e != nil && e.code != "tool_error":
			return nil, false, e
		case e != nil && f.Action() == "create" && nodeErrCode(got) == "not_found":
			// as expected: the file does not exist yet
		case e != nil:
			return editErr("read_failed", "could not read "+f.Path()+" (it may not exist or not be UTF-8 text); check the path with list_files")
		case f.Action() == "create":
			return editErr("file_exists", "the patch creates "+f.Path()+" (its old side is /dev/null), but the file exists; write the patch against the existing file")
		default:
			p.before, _ = got["text"].(string)
			if eof, _ := got["eof"].(bool); !eof {
				return editErr("file_too_large", f.Path()+" is larger than 256 KB; apply_patch cannot edit it")
			}
		}
		if f.Action() == "create" {
			for _, h := range f.Hunks {
				for _, l := range h.Lines {
					if l.Kind != '+' {
						return editErr("invalid_patch", "the patch creates "+f.Path()+", so every line of it must start with +")
					}
				}
			}
		}
		var problem string
		if p.after, p.added, p.removed, problem = applyPatchFile(f, p.before); problem != "" {
			return editErr("hunk_failed", problem+". Nothing was written")
		}
		switch {
		case f.Action() == "delete" && p.after != "":
			return editErr("invalid_patch", "the patch deletes "+f.Path()+" (its new side is /dev/null) but does not remove every line; use delete_path to delete a file")
		case len(p.after) > editMaxFileBytes:
			return editErr("file_too_large", f.Path()+" would be larger than 256 KB after the patch")
		}
		if broke := syntaxBroken(f.Path(), p.before, p.after); broke != "" && f.Action() == "modify" {
			return editErr("edit_breaks_syntax", "the patch was NOT applied because it breaks the syntax of "+f.Path()+": "+broke+"; fix the patch and try again")
		}
		changed = changed || p.after != p.before || f.Action() != "modify"
		plans = append(plans, p)
	}
	if !changed {
		return editErr("no_changes", "the patch changes nothing: every hunk leaves its file as it is")
	}
	report := func() []Map {
		out := make([]Map, 0, len(plans))
		for _, p := range plans {
			out = append(out, Map{"path": p.file.Path(), "action": p.file.Action(), "hunks": len(p.file.Hunks), "added": p.added, "removed": p.removed})
		}
		return out
	}
	if patchDryRun(c.tool, c.args) {
		// SECURITY: a dry run stops here, before the first write.
		return Map{"dry_run": true, "would_apply": true, "files": report(),
			"note": "The patch fits. Nothing was written: call apply_patch again without dry_run to apply it."}, false, nil
	}
	// Step 2: write. Each write is pinned to what step 1 read (CWE-367); a refused write puts the earlier ones back.
	sha := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	write := func(p *patchPlan) *apiErr {
		var e *apiErr
		switch p.file.Action() {
		case "create":
			_, e = sub("write_file", Map{"path": p.file.Path(), "text": p.after, "must_not_exist": true, "create_parents": true})
		case "delete":
			_, e = sub("delete_path", Map{"path": p.file.Path()})
		default:
			_, e = sub("write_file", Map{"path": p.file.Path(), "text": p.after, "expected_sha256": sha(p.before)})
		}
		return e
	}
	undo := func(p *patchPlan) *apiErr {
		var e *apiErr
		switch p.file.Action() {
		case "create":
			_, e = sub("delete_path", Map{"path": p.file.Path()})
		case "delete":
			_, e = sub("write_file", Map{"path": p.file.Path(), "text": p.before, "must_not_exist": true})
		default:
			_, e = sub("write_file", Map{"path": p.file.Path(), "text": p.before, "expected_sha256": sha(p.after)})
		}
		return e
	}
	for i := range plans {
		e := write(&plans[i])
		if e == nil {
			continue
		}
		var left []string
		for j := i - 1; j >= 0; j-- {
			if undo(&plans[j]) != nil {
				left = append(left, plans[j].file.Path())
			}
		}
		if e.code != "tool_error" && len(left) == 0 {
			return nil, false, e // the gateway or node refused the call (busy, no node): nothing is changed
		}
		msg := plans[i].file.Path() + " changed while patching or could not be written. "
		if len(left) == 0 {
			return editErr("write_failed", msg+"No file was changed; read the files again and retry")
		}
		out, _, _ := editErr("write_failed", msg+"These files keep the patch's changes because they could not be put back: "+strings.Join(left, ", "))
		out["partly_applied"] = left
		return out, true, nil
	}
	paths := make([]string, 0, len(plans))
	added, removed := 0, 0
	for _, p := range plans {
		added, removed = added+p.added, removed+p.removed
		if p.file.Action() != "delete" {
			paths = append(paths, p.file.Path())
		}
	}
	res := Map{"applied": true, "files": report(), "added": added, "removed": removed}
	if d := g.editLint(c, "apply_patch", paths); d != nil {
		res["diagnostics"] = d
	}
	return res, false, nil
}

// nodeErrCode returns the error code of a node tool's structured error answer ({"error": {"code", "message"}}), or "".
func nodeErrCode(st Map) string {
	e, _ := st["error"].(Map)
	code, _ := e["code"].(string)
	return code
}
