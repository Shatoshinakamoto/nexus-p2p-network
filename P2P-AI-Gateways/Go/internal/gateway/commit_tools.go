package gateway

// commit_tools.go -- git_commit (toolkit `commit` 0.1.0, gateway kind): save the agent's work as a named checkpoint
// of the project (docs/features/git-commit-tool.md, ADR-019 T4; mode "checkpoint", the first of the three modes
// Pheonix chose on 2026-11-23).
//
// Purpose: sandbox jobs run on a snapshot of the node's copy that is thrown away, so `git commit` there never
// reaches anything. git_commit instead brings the copy's changes back into the project as a new version (the
// workspace delta collection, node_workspace_delta.go) and keeps that version as a checkpoint: a project snapshot
// with Kind "checkpoint", the commit message and the previous checkpoint (projects_api.go, saveSnapshot). It can be
// looked at, downloaded (export) and restored like every snapshot.
//
// The first git_commit of a project first keeps the project as it is as a "Starting point" checkpoint, so the
// first real checkpoint has something to be compared with (its patch shows only the agent's change).
//
// Inputs: {message, mode?} from a caller or a model (untrusted). Output: the checkpoint id, the version, and how many
// files were added, changed and deleted; or a refusal (nothing to commit, a conflict, the snapshot limit).
//
// SECURITY:
//   - Write class (Write: true): the editor role, and a per-call approval in agent runs and MCP exec sessions
//     (toolApproval "required"; NIST AC-3, OWASP LLM06). startDelta checks the role again.
//   - The message is data (CWE-77, CWE-93): valid UTF-8, at most 4000 bytes, control characters other than line
//     breaks and tabs removed, CRLF made LF; it is stored and shown, never put on a command line.
//   - What becomes the version is decided by the existing delta checks: hashes, malware scan, no silent overwrite
//     (NIST SI-7, CWE-345, CWE-362).
//   - The checkpoint names the version the delta committed; when the project moved on in between, no checkpoint is
//     made rather than one that holds someone else's changes (CWE-362).
//   - Bounded: the wait ends with the call's deadline; the collection itself has its own limits (CWE-400).
//
// Dependencies: standard library only.

import (
	"errors"
	"log"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	commitToolkitVersion   = "0.3.0"
	snapshotKindCheckpoint = "checkpoint"
	commitMaxMessageBytes  = 4000
	// nodeFeatureDelta: the copy's node can send its changes back (nodeToolNames); git_commit needs it.
	nodeFeatureDelta = "#workspace_delta"
	// commitInlinePatchBytes: a patch up to this size is put in the answer itself (mode patch); a bigger one is
	// only linked, so a tool result stays small for the model's context (CWE-400).
	commitInlinePatchBytes = 32 << 10
)

func init() {
	tools := []workspaceTool{{Name: "git_commit", Write: true,
		Desc: "Save your changes to the project with a commit message, as a named checkpoint (like a git commit): the " +
			"workspace copy's changes become the project's next version and the checkpoint can be shown, downloaded or " +
			"restored later. Call it when a piece of work is done and the tests pass. Needs the user's approval.",
		Params: Map{"type": "object", "additionalProperties": false, "required": []string{"message"}, "properties": Map{
			"message": Map{"type": "string", "minLength": 1, "maxLength": commitMaxMessageBytes,
				"description": "Commit message: a short first line (what changed), then optionally a blank line and more detail."},
			"mode": Map{"type": "string", "enum": []string{"checkpoint"},
				"description": "checkpoint (default): keep the version in the project with this message."},
		}}}}
	gatewayWriteToolkits["commit"] = true // reviewed write toolkit (tool_registry.go)
	// Shown as available only where the copy's node (approved, at the caller's level) can send changes back and
	// offers write tools: on a read-only node the copy never changes, so there is never anything to commit.
	gatewayToolNeeds["git_commit"] = []string{nodeFeatureDelta, "write_file"}
	registerGatewayToolkit("commit", commitToolkitVersion, tools, map[string]gatewayToolHandler{"git_commit": commitTool})
	// Offered only where copies can send their changes back (workspace sync and uploads on).
	toolkitGates["commit"] = func(g *Gateway) bool { return g.attach != nil && g.Cfg.WorkspaceSync && g.uploads != nil }
}

// commitMessage checks and cleans a commit message; it returns the message, its subject (first line, cut to the
// snapshot label size) or a refusal text.
//
// SECURITY: control characters other than "\n" and "\t" are dropped, so a message cannot carry terminal escapes or
// stray carriage returns into a log, a patch header or a viewer (CWE-93, CWE-150).
func commitMessage(v any) (msg, subject, refusal string) {
	s, isStr := v.(string)
	if !isStr || len(s) > commitMaxMessageBytes || !utf8.ValidString(s) {
		return "", "", "message must be text of at most 4000 bytes"
	}
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			return r
		}
		return -1
	}, s)
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", "message must not be empty"
	}
	subject, _, _ = strings.Cut(s, "\n")
	subject, _ = capUTF8(strings.TrimSpace(subject), maxSnapshotLabelBytes)
	return s, subject, ""
}

// commitRefusal is a git_commit answer that is not an error of the call but a result the model must act on.
func commitRefusal(pid, code, msg string, extra Map) (Map, bool, *apiErr) {
	m := Map{"object": "workspace.checkpoint", "project_id": pid, "committed": false, "reason": code, "message": msg}
	for k, v := range extra {
		m[k] = v
	}
	return m, true, nil
}

// commitTool runs git_commit {message, mode?}.
func commitTool(g *Gateway, c *toolCall) (Map, bool, *apiErr) {
	for k := range c.args {
		// SECURITY: deny unknown arguments (CWE-20); a model must not think it set a remote or an author.
		if k != "message" && k != "mode" {
			return nil, false, badToolArg("git_commit takes message and mode only")
		}
	}
	msg, subject, refusal := commitMessage(c.args["message"])
	if refusal != "" {
		return nil, false, badToolArg(refusal)
	}
	mode := "checkpoint"
	if v, has := c.args["mode"]; has && v != nil {
		// SECURITY: allow-list of modes (CWE-20).
		if v != "checkpoint" && v != "patch" && v != "local" {
			return nil, false, badToolArg("mode must be checkpoint, patch or local")
		}
		mode = v.(string)
	}
	if c.key == nil || c.pr == nil {
		return nil, false, newErr(500, "git_commit needs the caller's key", "internal")
	}
	pid := c.pr.ID
	if e := g.commitStartingPoint(c.keyID, pid); e != nil {
		return nil, false, e
	}
	ds, _, e := g.startDelta(c.key, pid, c.os, "", false) // the copy the call ran on (ADR-035 U1b)
	if e != nil {
		return nil, false, e
	}
	select {
	case <-ds.done:
	case <-c.ctx.Done():
		// The collection goes on; its result shows in GET .../workspace/sync ("delta").
		return commitRefusal(pid, "still_running", "the changes are still being collected; no checkpoint was made. "+
			"Check GET /v1/projects/{id}/workspace/sync and call git_commit again when it has finished", nil)
	}
	g.attach.wsync.mu.Lock()
	state, version, conflicts, reason := ds.State, ds.Version, append([]string{}, ds.Conflicts...), ds.Error
	counts := Map{"added": ds.Added, "modified": ds.Modified, "deleted": ds.Deleted, "base_version": ds.BaseVersion}
	merged := ds.Merged
	g.attach.wsync.mu.Unlock()
	switch state {
	case "committed":
	case "unchanged":
		return commitRefusal(pid, "nothing_to_commit", "nothing to commit: the workspace copy has no changes since the project's version", counts)
	case "conflict":
		counts["conflicts"] = conflicts
		return commitRefusal(pid, "conflict", "the project changed the same files since the copy was made; nothing was saved. "+
			"Copy the project again and redo the change", counts)
	default:
		if reason == codeFlowNeedsOwner || reason == codeFlowNeedsConfirm {
			// SECURITY: a tool call never carries the owner's confirmation (flow_guard.go; OWASP LLM06).
			return commitRefusal(pid, reason, "the changes touch the project's flow, instruction or check files (P2P-AI.md, AGENTS.md, "+
				".p2p-ai/, .p2p/checks.json or the flow's instructions file); nothing was saved. Undo those edits, or ask the project owner to collect "+
				"the copy with confirm_flow_change: true", counts)
		}
		if reason == "" {
			reason = "failed"
		}
		return commitRefusal(pid, reason, "the changes could not be collected ("+reason+"); nothing was saved", counts)
	}
	base := SnapshotMeta{Kind: snapshotKindCheckpoint, Label: subject, Message: msg}
	if mode == "local" {
		base.Local = localPending // the person's app lists it, commit_local.go
	}
	meta, err := g.saveSnapshot(c.keyID, pid, base, version)
	switch {
	case errors.Is(err, errProjectLimit):
		counts["version"] = version
		return commitRefusal(pid, "snapshot_limit", "the changes are saved as version "+itoa(int(version))+
			", but the project already keeps the most snapshots; delete one to make checkpoints again", counts)
	case errors.Is(err, errProjectConflict):
		counts["version"] = version
		return commitRefusal(pid, "moved_on", "the changes are saved as version "+itoa(int(version))+
			", but the project changed again before the checkpoint; no checkpoint was made", counts)
	case err != nil:
		return nil, false, projectErr(err)
	}
	// SECURITY: audit record (NIST AU-2): who saved which version; never the message (it is project text).
	log.Printf("workspace commit: key %s made checkpoint %s of project %s at version %d", c.keyID, meta.ID, pid, version)
	out := Map{"object": "workspace.checkpoint", "project_id": pid, "committed": true, "checkpoint_id": meta.ID,
		"version": version, "subject": subject, "merged": merged, "file_count": meta.Files}
	for k, v := range counts {
		out[k] = v
	}
	if meta.Prev != "" {
		out["prev"] = meta.Prev
	}
	if mode == "local" {
		out["local"] = localPending
		out["note"] = "the user's IDE or desktop app shows this commit; it is made in their repository only after they approve"
	}
	if mode == "patch" || mode == "local" {
		out["patch_url"] = "/v1/projects/" + pid + "/checkpoints/" + meta.ID + "/patch"
		if pr, _, err := g.projects.Get(c.keyID, pid); err == nil {
			if b, skipped, pe := g.checkpointPatchFor(pr, meta.ID); pe == nil {
				out["patch_bytes"] = len(b)
				out["patch_skipped"] = append([]string{}, skipped...)
				if len(b) <= commitInlinePatchBytes {
					out["patch"] = string(b)
				}
			}
		}
	}
	return out, false, nil
}

// commitStartingPoint keeps the project's current version as a "Starting point" checkpoint when the project has no
// checkpoint yet. It must run before the delta: afterwards the old version's file records may already be gone.
//
// SECURITY: the check and the save happen under the project's lock (saveSnapshotIf), so two first commits cannot
// both add one (CWE-367). A full snapshot list is not an error here: git_commit answers snapshot_limit later.
func (g *Gateway) commitStartingPoint(keyID, pid string) *apiErr {
	hasCheckpoint := func(p *Project) bool {
		for _, s := range p.Snapshots {
			if s.Kind == snapshotKindCheckpoint {
				return true
			}
		}
		return false
	}
	_, err := g.saveSnapshotIf(keyID, pid, SnapshotMeta{Kind: snapshotKindCheckpoint, Label: "Starting point",
		Message: "Starting point\n\nThe project as it was before the first git_commit."}, -1,
		func(p *Project) bool { return !hasCheckpoint(p) })
	switch {
	case err == nil, errors.Is(err, errSnapshotSkipped), errors.Is(err, errProjectLimit):
		return nil
	default:
		return projectErr(err)
	}
}
