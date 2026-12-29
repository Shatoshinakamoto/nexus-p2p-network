// node_workspace_delta.go brings the changes a node made to its workspace copy back into the
// project as a new version (MASTER-TODO section 4, slice D2b; guide
// docs/features/node-workspace-sync.md, section "Bringing changes back"; NODE-SPEC section
// 3.4 workspace_delta; design record docs/features/files-workspaces-agents-mcp-design.md D7).
//
//	POST /v1/projects/{id}/workspace/sync/delta   collect the copy's changes and commit them  (editor)
//	GET  /v1/projects/{id}/workspace/sync         shows the last collection under "delta"     (viewer)
//	POST /v1/node/files                           node listener: upload one changed file      (attached node)
//
// How it works: the gateway sends the node that holds the project's ready copy a signed
// workspace_delta command naming the copy's version and manifest digest, an upload grant
// and limits. The node compares its folder with the manifest it built, uploads every new or
// changed file to POST /v1/node/files (session token, grant, declared SHA-256 and path), and
// answers with the changed files (by the ids the uploads returned), the deleted paths and the
// digest of its whole tree. The gateway checks that answer against what it received and
// against the copy it sent, waits until the malware scan released every file, and commits:
//   - when the project is still at the copy's version: as the next version;
//   - when it has moved on: only if no path the node touched changed on the gateway since
//     the copy, in which case the node's changes are applied on top of the newer version.
//     Otherwise nothing is committed and the state is "conflict", with the paths involved.
//
// After a commit the copy is refreshed to the new version (the node reuses its own files).
//
// Inputs / trust boundaries: the project route carries a user API key (role checked when the
// collection starts and again when it commits). The upload route and the command result come
// from an attached node and are untrusted: bytes, paths, lists and counts are all checked.
//
// SECURITY controls:
//   - Least privilege: an upload grant names one peer and one project, expires with the
//     command, and caps files, bytes and attempts; only its hash is kept (CWE-639, CWE-770,
//     NIST AC-6).
//   - Integrity: every upload is hashed and must match its declared SHA-256 and length; the
//     answer must name exactly uploaded files, delete only paths of the copy, and reproduce
//     the digest of the node's tree (NIST SI-7, CWE-345).
//   - No silent overwrite: a commit applies only on the copy's version, or on paths nobody
//     changed since the copy (CWE-362; design record D7).
//   - Untrusted content: files from a node pass the same type allow-list and malware scan as
//     user uploads and are committed only once released (NIST SI-3, CWE-434); they count
//     toward the project owner's storage quota (CWE-770).
//   - Fail safe: received files carry an expiry until they are committed, so a crash leaves
//     no lasting orphans; on any failure they are deleted (NIST SI-12, CWE-459).
//   - Users see fixed reason codes only (CWE-209); logs carry ids and counts (NIST AU-2,
//     AU-3, CWE-532).
//
// Dependencies: Go standard library only.
package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"time"
)

// maxDeltaChanges bounds the changed plus deleted paths of one collection, which also keeps
// the node's answer well under the default request body limit (a variable so tests can
// lower it).
var maxDeltaChanges = 2000

// deltaAfterStore, when set (tests only), runs after an upload is stored and before it is
// registered with its grant.
var deltaAfterStore func()

const (
	// workspaceDeltaFeature is the capability a node advertises when it understands
	// workspace_delta.
	workspaceDeltaFeature = "delta_v1"
	// maxDeltaConflictPaths bounds the conflicting paths a delta state lists.
	maxDeltaConflictPaths = 20
	// deltaRecordTTL is how long a received file lives unless it is committed.
	deltaRecordTTL = time.Hour
	// sourceNodeDelta marks records a node sent back.
	sourceNodeDelta = "node_delta"
)

// deltaScanPoll is how often a collection checks whether the scanner released its files (a
// variable so tests can shorten it).
var deltaScanPoll = 200 * time.Millisecond

// uploadGrant lets one peer upload the changed files of one collection.
type uploadGrant struct {
	peerID   string
	owner    string // record owner, "project:<id>"
	ownerKey string // the project owner's key id (storage quota)
	maxFiles int
	maxBytes int64 // all files together
	maxFile  int64 // one file
	expires  time.Time
	files    map[string]syncRef // received file id -> what was received
	bytes    int64              // received plus in flight
	attempts int
	// refusal is the gateway's own reason for refusing an upload, shown instead of the
	// node's less specific error.
	refusal string
}

// deltaSync is the state of a project's last collection.
type deltaSync struct {
	PeerID      string
	DraftID     string // "" when the copy came from main, else the draft it commits into (ADR-035 U4a)
	BaseVersion int64  // the copy's version
	Version     int64  // the version committed
	State       string
	Error       string
	Added       int
	Modified    int
	Deleted     int
	Bytes       int64 // bytes received
	Merged      bool  // committed on top of a newer version
	Conflicts   []string
	StartedAt   int64
	FinishedAt  int64
	grantHash   string
	// done is closed when the collection has ended, whatever its outcome (git_commit waits on it, commit_tools.go).
	done chan struct{}
}

// deltaOutcome is a checked node answer: the received files it names, in path order, and
// the paths it deletes.
type deltaOutcome struct {
	changes []syncRef
	deleted []string
}

// deltaView is the JSON form of a collection's state.
func deltaView(pid string, d *deltaSync) Map {
	m := Map{"object": "workspace.delta", "project_id": pid, "state": d.State, "peer_id": d.PeerID,
		"base_version": d.BaseVersion, "started_at": d.StartedAt}
	if d.DraftID != "" {
		// base_version and version are then the draft's versions, not main's.
		m["draft_id"] = d.DraftID
	}
	if d.State != "pending" {
		m["finished_at"] = d.FinishedAt
		m["added"], m["modified"], m["deleted"], m["bytes"] = d.Added, d.Modified, d.Deleted, d.Bytes
	}
	if d.State == "committed" {
		m["version"], m["merged"] = d.Version, d.Merged
	}
	if len(d.Conflicts) > 0 {
		m["conflicts"] = append([]string{}, d.Conflicts...)
	}
	if d.Error != "" {
		m["error"] = d.Error
	}
	return m
}

// handleWorkspaceDelta serves POST /v1/projects/{id}/workspace/sync/delta.
func (g *Gateway) handleWorkspaceDelta(w http.ResponseWriter, r *http.Request, k *APIKey, id string) *apiErr {
	// Optional body {"os": "windows"} picks the Windows copy (ADR-035 U1b); same allow-list as a copy request.
	opt, e := readSyncOptions(w, r)
	if e != nil {
		return e
	}
	_, view, e := g.startDelta(k, id, opt.OS, opt.DraftID, opt.ConfirmFlow)
	if e != nil {
		return e
	}
	send(w, 202, view, nil)
	return nil
}

// startDelta starts collecting the changes of project id's ready copy (of kind osWant; "" picks the
// default copy, else the Windows one, resolveLocked) for key k and returns the collection (its
// done channel closes when it ends) and its first view. Used by the route above and by git_commit.
//
// SECURITY: the editor role is checked here, so every caller gets the same rule (NIST AC-3).
//
// draftID, when set, must be the draft the copy was made from: a collection always goes where the
// copy came from (main or that draft), so naming another draft is a 409, never a silent switch.
//
// confirmFlow is the caller's confirm_flow_change; it counts only for the project owner and only for a
// collection into main (flow_guard.go). A draft takes any change; its promote asks.
func (g *Gateway) startDelta(k *APIKey, id, osWant, draftID string, confirmFlow bool) (*deltaSync, Map, *apiErr) {
	if g.attach == nil || !g.Cfg.WorkspaceSync || g.uploads == nil {
		return nil, nil, newErr(503, "workspace sync is not enabled on this gateway", "service_unavailable")
	}
	pr, role, err := g.projects.Get(k.ID, id)
	if err != nil {
		return nil, nil, projectErr(err)
	}
	// SECURITY: a collection writes a new version, so it needs edit rights (AC-3).
	if !roleAtLeast(role, roleEditor) {
		return nil, nil, projectErr(errForbiddenRole)
	}
	// SECURITY: the node may upload at most what the owner's quota still allows (CWE-770).
	budget := g.Cfg.UploadOwnerQuotaBytes - g.ownerUsedBytes(pr.OwnerKeyID)
	if budget <= 0 {
		e := newErr(429, "the project owner's storage quota is exceeded", "quota_exceeded")
		e.retry = 60
		return nil, nil, e
	}
	a := g.attach
	offline := a.offlineAfter()
	a.wsync.mu.Lock()
	a.wsync.initLocked()
	key := a.wsync.resolveLocked(id, osWant)
	st := a.wsync.projects[key]
	fail := func(e *apiErr) *apiErr {
		a.wsync.mu.Unlock()
		return e
	}

	switch {
	case st != nil && st.State == "pending":
		return nil, nil, fail(newErr(409, "a copy of this project is still running", "sync_in_progress"))
	case st == nil || st.State != "ready":
		return nil, nil, fail(newErr(409, "no copy of this project is on a node; start one with POST .../workspace/sync", "no_copy"))
	case draftID != "" && st.DraftID != draftID:
		return nil, nil, fail(newErr(409, "this copy was not made from that draft", "copy_not_from_draft"))
	case st.DraftID != "" && pr.draftIndex(st.DraftID) < 0:
		// The copy's draft was promoted or deleted: refuse before the node uploads anything. The
		// commit checks again (commitDeltaToDraft), since the draft can go while a collection runs.
		return nil, nil, fail(newErr(409, "the draft this copy was made from is gone; copy the project again", "draft_gone"))
	case a.wsync.deltaRunningLocked(key):
		return nil, nil, fail(newErr(409, "the copy's changes are already being collected", "delta_in_progress"))
	case a.wsync.tools[key]:
		// SECURITY: collect only once the running tool call has finished changing files (CWE-362).
		return nil, nil, fail(newErr(409, "a tool call on this project is running; retry shortly", "tool_in_progress"))
	case a.peerState(st.PeerID, st.session, offline) != "":
		return nil, nil, fail(newErr(409, "the node that held the copy left or restarted; copy the project again", "copy_stale"))
	case a.wsync.pending >= maxConcurrentSyncs:
		return nil, nil, fail(newErr(503, "too many workspace copies are running; retry shortly", "busy"))
	}
	a.mu.Lock()
	p := a.peers[st.PeerID]
	if p == nil || !hasWorkspaceFeature(p, workspaceDeltaFeature) || !a.approved(p.peerID) {
		a.mu.Unlock()
		return nil, nil, fail(newErr(409, "the node that holds the copy cannot send changes back", "delta_unsupported"))
	}
	token := randHex(32)
	gh := sha256Hex([]byte(token))
	// SECURITY: only the grant's hash is kept; it names this peer and this project (CWE-639).
	a.wsync.uploads[gh] = &uploadGrant{peerID: p.peerID, owner: pr.recordOwner(), ownerKey: pr.OwnerKeyID,
		maxFiles: maxDeltaChanges, maxBytes: budget, maxFile: g.Cfg.UploadMaxFileBytes,
		expires: time.Now().Add(syncTimeout), files: map[string]syncRef{}}
	body := Map{"workspace_id": st.WorkspaceID, "project_id": id, "version": st.Version, "manifest_sha256": st.Manifest,
		"grant": token, "max_changes": maxDeltaChanges, "max_bytes": budget, "max_file_bytes": g.Cfg.UploadMaxFileBytes,
		"origin": "public"}
	cid, ch, queued := a.enqueueLocked(p, "workspace_delta", body, true)
	a.mu.Unlock()
	if !queued {
		delete(a.wsync.uploads, gh)
		return nil, nil, fail(newErr(503, "the node is busy; retry shortly", "busy"))
	}
	ds := &deltaSync{PeerID: st.PeerID, DraftID: st.DraftID, BaseVersion: st.Version, State: "pending", StartedAt: time.Now().Unix(), grantHash: gh,
		done: make(chan struct{})}
	a.wsync.deltas[key] = ds
	a.wsync.pending++
	cp := *st // a ready copy is not changed while its delta runs (startSync refuses)
	view := deltaView(id, ds)
	a.wsync.mu.Unlock()
	log.Printf("workspace sync: key %s started collecting changes of project %s version %d from peer %s",
		k.ID, id, cp.Version, cp.PeerID)
	// Tracked like the upload workers, so Close waits for the cleanup this goroutine does.
	g.uploads.workers.Add(1)
	go func() {
		defer g.uploads.workers.Done()
		a.awaitDelta(id, ds, &cp, k.ID, cid, ch, offline, confirmFlow)
	}()
	return ds, view, nil
}

// headBuf keeps the first 512 bytes written to it (what the type check sniffs).
type headBuf struct{ b []byte }

func (h *headBuf) Write(p []byte) (int, error) {
	if room := 512 - len(h.b); room > 0 {
		h.b = append(h.b, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// receiveFile serves POST /v1/node/files on the node listener: one file of a collection.
// Headers: Authorization (node session), X-P2P-Grant (from the signed command),
// X-Content-SHA256 (of the body), X-P2P-Path (the workspace path, percent-encoded) and
// Content-Length. Answers 200 {file_id}.
//
// SECURITY: the grant must belong to the caller's peer and be unexpired; room for the file
// is reserved before any byte is read, the body is read up to the declared length only, and
// the content must match its declared digest, pass the type allow-list and fit the owner's
// quota before a record is kept (CWE-639, CWE-400, CWE-434, CWE-770, NIST SI-7).
func (a *nodeAttach) receiveFile(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	p, e := a.session(r, ip)
	if e != nil {
		return e
	}
	g := a.g
	gh, okGrant := grantDigest(r) // the token's digest; a forwarded call carries only that (shared_node_sessions.go)
	sha := r.Header.Get("X-Content-SHA256")
	wpath, perr := url.PathUnescape(r.Header.Get("X-P2P-Path"))
	size := r.ContentLength
	if !okGrant || !grantTokenRe.MatchString(sha) || g.uploads == nil {
		return newErr(400, "missing or malformed upload headers", "invalid_request")
	}
	if size < 0 {
		return newErr(411, "Content-Length is required", "length_required")
	}
	a.wsync.mu.Lock()
	gr := a.wsync.uploads[gh]
	if gr == nil || gr.peerID != p.peerID || !time.Now().Before(gr.expires) || gr.attempts >= 2*gr.maxFiles+16 {
		a.wsync.mu.Unlock()
		log.Printf("workspace sync: refused an upload from peer %s (no matching grant)", p.peerID)
		return newErr(403, "upload not granted", "forbidden")
	}
	gr.attempts++
	refuse := func(reason string, e *apiErr) *apiErr {
		gr.refusal = reason
		a.wsync.mu.Unlock()
		log.Printf("workspace sync: refused an upload from peer %s (%s)", p.peerID, reason)
		return e
	}
	switch {
	case perr != nil || !validWorkspacePath(wpath):
		return refuse("invalid_path", newErr(400, "invalid workspace path", "invalid_request"))
	case len(gr.files) >= gr.maxFiles:
		return refuse("too_many_changes", newErr(413, "too many files", "too_large"))
	case size > gr.maxFile || gr.bytes+size > gr.maxBytes:
		return refuse("too_large", newErr(413, "file too large", "too_large"))
	}
	gr.bytes += size // reserved now, released on any failure below
	owner, ownerKey := gr.owner, gr.ownerKey
	a.wsync.mu.Unlock()
	release := func(reason string) {
		a.wsync.mu.Lock()
		gr.bytes -= size
		if reason != "" {
			gr.refusal = reason
		}
		a.wsync.mu.Unlock()
		if reason != "" {
			log.Printf("workspace sync: refused an upload from peer %s (%s)", p.peerID, reason)
		}
	}

	// Large files on slow links need longer than the listener's read timeout.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(60*time.Second + time.Duration(size/minFetchRate)*time.Second))
	tmp, err := os.CreateTemp(g.uploads.dir, "node-delta-*")
	if err != nil {
		release("")
		return newErr(503, "storage unavailable; retry shortly", "busy")
	}
	tmpName := tmp.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.Remove(tmpName)
		}
	}()
	h := sha256.New()
	head := &headBuf{}
	// SECURITY: read at most the declared length (CWE-400).
	n, err := io.Copy(io.MultiWriter(tmp, h, head), http.MaxBytesReader(w, r.Body, size))
	cerr := tmp.Close()
	if err != nil || cerr != nil || n != size {
		release("")
		return newErr(400, "upload incomplete", "invalid_request")
	}
	if hex.EncodeToString(h.Sum(nil)) != sha {
		release("")
		return newErr(409, "content does not match its digest", "conflict")
	}
	// SECURITY: the same type allow-list as user uploads, by name and content, with the
	// whole-file check for Office and OpenDocument files (CWE-434, CWE-829).
	media, err := g.uploads.policy.CheckPath(path.Base(wpath), head.b, tmpName)
	if err != nil {
		// SECURITY: fixed reason and extension only, quoted, never the path (CWE-117, CWE-532).
		log.Printf("workspace sync: peer %s: a delta file was refused: %q", p.peerID, err.Error())
		release("file_type_not_allowed")
		return newErr(415, "file type not allowed", "unsupported_media_type")
	}
	name := path.Base(wpath)
	if _, err := safeAttachmentFilename(name); err != nil {
		name = "file"
	}
	state, scan := g.newFileMeta()
	rec, err := g.AttachmentStore.AddFile(AttachmentMeta{Owner: owner, Filename: name, Purpose: "workspace",
		ContentType: media, State: state, ScanStatus: scan, Source: sourceNodeDelta, PeerID: p.peerID,
		// SECURITY: deleted by the sweep unless committed (fail safe after a crash, SI-12).
		ExpiresAtUnix: time.Now().Add(deltaRecordTTL).Unix()}, tmpName, size, sha)
	if err != nil {
		release("")
		return newErr(503, "storage unavailable; retry shortly", "busy")
	}
	keepTmp = true // moved into the store
	// SECURITY: the file counts toward the project owner's quota (CWE-770).
	if g.ownerUsedBytes(ownerKey) > g.Cfg.UploadOwnerQuotaBytes {
		_ = g.AttachmentStore.Delete(owner, rec.ID)
		release("quota_exceeded")
		return newErr(507, "storage quota exceeded", "quota_exceeded")
	}
	if deltaAfterStore != nil {
		deltaAfterStore()
	}
	a.wsync.mu.Lock()
	if a.wsync.uploads[gh] != gr {
		// The collection ended (or its project was deleted) while this file arrived.
		a.wsync.mu.Unlock()
		_ = g.AttachmentStore.Delete(owner, rec.ID)
		return newErr(403, "upload not granted", "forbidden")
	}
	gr.files[rec.ID] = syncRef{Path: wpath, SHA256: sha, Bytes: size, FileID: rec.ID}
	a.wsync.mu.Unlock()
	if rec.State == AttachmentQuarantined && rec.ScanStatus == ScanPending {
		g.queueScan(rec.ID)
	}
	send(w, 200, Map{"file_id": rec.ID}, nil)
	return nil
}

// awaitDelta waits for the node's answer, checks it, waits for the scans and commits. It
// always ends the upload grant and deletes every received file it does not commit.
func (a *nodeAttach) awaitDelta(pid string, ds *deltaSync, cp *projectSync, keyID, cid string, ch chan Map, offline time.Duration, confirmFlow bool) {
	if ds.done != nil {
		defer close(ds.done)
	}
	g := a.g
	res, reason := a.waitResult(ch, cp.PeerID, cp.session, cid, offline)
	// No upload is accepted after this point.
	a.wsync.mu.Lock()
	gr := a.wsync.uploads[ds.grantHash]
	delete(a.wsync.uploads, ds.grantHash)
	received := map[string]syncRef{}
	refusal, owner := "", ""
	var bytes int64
	if gr != nil {
		for id, ref := range gr.files {
			received[id] = ref
			bytes += ref.Bytes
		}
		refusal, owner = gr.refusal, gr.owner
	}
	a.wsync.mu.Unlock()
	if gr == nil {
		reason = "project_deleted" // forgetProjectSync ended the grant
	}

	var out *deltaOutcome
	if reason == "" {
		reason, out = checkDeltaResult(res, cp, received)
	}
	if reason != "" && refusal != "" {
		reason = refusal // the gateway's own reason is the more specific one
	}
	var recs map[string]*Attachment
	if reason == "" && len(out.changes)+len(out.deleted) > 0 {
		recs, reason = a.waitReleased(owner, out.changes)
	}
	committed, unchanged := false, false
	var updated *Project
	var conflicts []string
	var merged bool
	var removed []string
	var newVersion int64 // main's or the draft's version after the commit
	if reason == "" && len(out.changes)+len(out.deleted) == 0 {
		unchanged = true
	} else if reason == "" {
		ids := make([]string, len(out.changes))
		for i, c := range out.changes {
			ids[i] = c.FileID
		}
		// SECURITY: clear the expiry before the commit, so a crash between the two can leave
		// an orphan but can never expire committed content (CWE-459 vs data loss).
		if err := g.AttachmentStore.keepRecords(owner, ids); err != nil {
			reason = "internal"
		} else {
			if cp.DraftID != "" {
				// SECURITY: a copy made from a draft commits into that draft only; main changes
				// only on promote (ADR-035 U4a, CWE-15).
				updated, removed, merged, conflicts, newVersion, err = g.commitDeltaToDraft(pid, keyID, cp, out, recs)
			} else {
				updated, removed, merged, conflicts, err = g.commitDelta(pid, keyID, cp, out, recs, confirmFlow)
				if updated != nil {
					newVersion = updated.Version
				}
			}
			switch {
			case err == nil:
				committed = true
			case errors.Is(err, errDeltaNoChange):
				unchanged = true
			default:
				reason = deltaCommitReason(err)
			}
		}
	}
	// Received files that are not part of the new version are deleted: all of them unless
	// committed, and then those the commit did not use (collectWorkspaceGarbage keeps what
	// the manifest or a snapshot references).
	cand := make([]string, 0, len(received))
	for id := range received {
		cand = append(cand, id)
	}
	if committed {
		g.collectWorkspaceGarbage(updated, append(removed, cand...))
	} else {
		for _, id := range cand {
			_ = g.AttachmentStore.Delete(owner, id)
		}
	}

	a.wsync.mu.Lock()
	a.wsync.pending--
	current := a.wsync.deltas[cp.key] == ds
	if current {
		ds.FinishedAt, ds.Bytes = time.Now().Unix(), bytes
		if out != nil {
			for _, c := range out.changes {
				if _, inBase := cp.base[c.Path]; inBase {
					ds.Modified++
				} else {
					ds.Added++
				}
			}
			ds.Deleted = len(out.deleted)
		}
		switch {
		case committed:
			ds.State, ds.Version, ds.Merged = "committed", newVersion, merged
		case unchanged:
			ds.State = "unchanged"
		case reason == "version_conflict":
			ds.State, ds.Error, ds.Conflicts = "conflict", reason, conflicts
		default:
			ds.State, ds.Error = "failed", reason
		}
	}
	a.wsync.mu.Unlock()
	switch {
	case !current:
		log.Printf("workspace sync: collection from project %s ended after the project was deleted", pid)
	case committed:
		log.Printf("workspace sync: key %s committed %d change(s) from peer %s to project %s draft %q (version %d, merged %t)",
			keyID, len(out.changes)+len(out.deleted), cp.PeerID, pid, cp.DraftID, newVersion, merged)
		// The node's copy still describes the old version: copy the new one, which the node
		// builds from the files it already has.
		// The refresh keeps the copy's system (cp.OS): a Windows copy stays on Windows.
		if _, _, e := a.startSync(updated, keyID, cp.OS, cp.DraftID); e != nil {
			log.Printf("workspace sync: refreshing the copy of project %s after the commit failed: %s", pid, e.code)
		}
	case unchanged:
		log.Printf("workspace sync: no changes in the copy of project %s on peer %s", pid, cp.PeerID)
	default:
		log.Printf("workspace sync: collecting changes of project %s from peer %s failed: %s", pid, cp.PeerID, reason)
	}
}

// checkDeltaResult validates a node's workspace_delta answer and returns "" with the
// outcome, or a fixed reason code.
//
// SECURITY: the answer is untrusted. It must name the copy that was sent; every change must
// be a file this collection received, under the path it was uploaded with, used once; every
// deletion a path of the copy; and the copy's manifest with those changes applied must have
// the tree digest the node reports (NIST SI-7, CWE-345, CWE-20).
func checkDeltaResult(res Map, cp *projectSync, received map[string]syncRef) (string, *deltaOutcome) {
	if code := nodeFailure(res); code != "" {
		return code, nil
	}
	ws, _ := res["workspace_id"].(string)
	ver, _ := res["version"].(float64)
	base, _ := res["base_manifest_sha256"].(string)
	if ws != cp.WorkspaceID || int64(ver) != cp.Version || base != cp.Manifest {
		return "manifest_mismatch", nil
	}
	rawC, okC := res["changes"].([]any)
	rawD, okD := res["deleted"].([]any)
	if !okC || !okD || len(rawC)+len(rawD) > maxDeltaChanges {
		return "invalid_delta", nil
	}
	out := &deltaOutcome{}
	seen := map[string]bool{}
	for _, x := range rawC {
		c, _ := x.(Map)
		p, _ := c["path"].(string)
		fid, _ := c["file_id"].(string)
		ref, got := received[fid]
		if !got || ref.Path != p || seen[p] {
			return "invalid_delta", nil
		}
		seen[p] = true
		out.changes = append(out.changes, ref)
	}
	for _, x := range rawD {
		p, _ := x.(string)
		if _, inBase := cp.base[p]; !inBase || seen[p] {
			return "invalid_delta", nil
		}
		seen[p] = true
		out.deleted = append(out.deleted, p)
	}
	// The node's tree, as the gateway now understands it, must be exactly what it reports.
	tree := make(map[string]syncRef, len(cp.base)+len(out.changes))
	for p, ref := range cp.base {
		tree[p] = ref
	}
	for _, p := range out.deleted {
		delete(tree, p)
	}
	for _, ref := range out.changes {
		tree[ref.Path] = ref
	}
	refs := make([]syncRef, 0, len(tree))
	for _, ref := range tree {
		refs = append(refs, ref)
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].Path < refs[j].Path })
	if md, _ := res["manifest_sha256"].(string); md != manifestDigest(refs) {
		return "manifest_mismatch", nil
	}
	sort.Slice(out.changes, func(i, j int) bool { return out.changes[i].Path < out.changes[j].Path })
	sort.Strings(out.deleted)
	return "", out
}

// waitReleased waits until the scanner has released every received file of changes and
// returns their records, or a reason: "file_rejected" (a file was found infected or is
// gone), "scan_timeout" or "gateway_stopping".
//
// SECURITY: content from a node enters the project only once released (NIST SI-3).
func (a *nodeAttach) waitReleased(owner string, changes []syncRef) (map[string]*Attachment, string) {
	deadline := time.NewTimer(syncTimeout)
	defer deadline.Stop()
	for {
		recs := make(map[string]*Attachment, len(changes))
		all := true
		for _, c := range changes {
			rec, err := a.g.AttachmentStore.Get(owner, c.FileID)
			if err != nil || rec.State == AttachmentRejected {
				return nil, "file_rejected"
			}
			if !rec.available() {
				all = false
			}
			recs[c.FileID] = rec
		}
		if all {
			return recs, ""
		}
		select {
		case <-time.After(deltaScanPoll):
		case <-deadline.C:
			return nil, "scan_timeout"
		case <-a.g.stop:
			return nil, "gateway_stopping"
		}
	}
}

// errDeltaNoChange means the gateway already holds everything the delta would write.
var errDeltaNoChange = errors.New("delta changes nothing")

// conflictsErr carries the conflicting paths out of the store update.
type conflictsErr struct{ paths []string }

func (e *conflictsErr) Error() string { return errProjectConflict.Error() }
func (e *conflictsErr) Unwrap() error { return errProjectConflict }

// commitDelta applies a checked delta to project pid under the store lock, as keyID (whose
// edit role is checked again here). It returns the updated project, the record ids the new
// manifest no longer uses, whether the delta was merged onto a newer version, and on a
// conflict the paths involved.
//
// Merge rule, per path the node touched: when the gateway already has the node's result
// there, nothing changes; when the path is as it was in the copy, the node's change applies;
// otherwise the path conflicts and nothing at all is committed.
//
// SECURITY: optimistic concurrency without silent overwrite (CWE-362); the result keeps
// the manifest limits and the portable-path checks (CWE-178, CWE-770).
// mergeDelta applies a collection to cur (main's or a draft's files at the moment of the commit).
// merged says cur moved since the copy was made (cp.base): a path changed both there and in the copy
// is a conflict; a path changed only in the copy is applied. It returns the new manifest and the file
// ids it no longer uses.
//
// SECURITY: same-path changes on both sides stop the commit (CWE-362, lost updates); the result is
// re-checked for path collisions and the project's file limit (CWE-22, CWE-770).
func (g *Gateway) mergeDelta(cur map[string]*WorkspaceEntry, merged bool, cp *projectSync, out *deltaOutcome,
	recs map[string]*Attachment, now int64, keyID string) (map[string]*WorkspaceEntry, []string, error) {
	files := make(map[string]*WorkspaceEntry, len(cur)+len(out.changes))
	for fp, fe := range cur {
		files[fp] = fe
	}
	var gone, clash []string
	changed := 0
	// apply handles one touched path; ref is nil for a deletion.
	apply := func(tp string, ref *syncRef) {
		c, inCur := cur[tp]
		b, inBase := cp.base[tp]
		wantGone := ref == nil
		switch {
		case wantGone && !inCur, !wantGone && inCur && c.SHA256 == ref.SHA256 && c.Size == ref.Bytes:
			return // the gateway already has the node's result
		case merged && !((!inCur && !inBase) || (inCur && inBase && c.SHA256 == b.SHA256 && c.Size == b.Bytes)):
			clash = append(clash, tp) // changed on the gateway since the copy
			return
		}
		changed++
		if inCur {
			gone = append(gone, c.FileID)
		}
		if wantGone {
			delete(files, tp)
			return
		}
		files[tp] = &WorkspaceEntry{FileID: ref.FileID, Size: ref.Bytes, SHA256: ref.SHA256,
			MediaType: recs[ref.FileID].ContentType, UpdatedAt: now, UpdatedBy: keyID}
	}
	for i := range out.changes {
		apply(out.changes[i].Path, &out.changes[i])
	}
	for _, tp := range out.deleted {
		apply(tp, nil)
	}
	if len(clash) > 0 {
		sort.Strings(clash)
		return nil, nil, &conflictsErr{paths: clash[:min(len(clash), maxDeltaConflictPaths)]}
	}
	if changed == 0 {
		return nil, nil, errDeltaNoChange
	}
	if len(files) > g.projectFileLimit() { // SECURITY: bounded project size (CWE-770)
		return nil, nil, errProjectLimit
	}
	if err := checkManifestPaths(files); err != nil {
		return nil, nil, err
	}
	return files, gone, nil
}

func (g *Gateway) commitDelta(pid, keyID string, cp *projectSync, out *deltaOutcome, recs map[string]*Attachment, confirmFlow bool) (*Project, []string, bool, []string, error) {
	var removed, conflicts []string
	merged := false
	now := time.Now().Unix()
	updated, err := g.projects.Update(keyID, pid, roleEditor, func(p *Project) error {
		merged = p.Version != cp.Version
		files, gone, err := g.mergeDelta(p.Files, merged, cp, out, recs, now, keyID)
		if err != nil {
			return err
		}
		// SECURITY: a model that edits these files in its copy must not steer the next run without the owner's
		// confirmation (flow_guard.go; CWE-862, CWE-269, OWASP LLM06). The copy keeps the work.
		if _, err := g.checkFlowChange(p, keyID, confirmFlow, files); err != nil {
			return err
		}
		before := p.Files
		p.Files = files
		p.Version++
		p.recordVersion(VersionSourceNodeSync, keyID, before, now)
		removed = gone
		return nil
	})
	var ce *conflictsErr
	if errors.As(err, &ce) {
		conflicts = ce.paths
	}
	return updated, removed, merged, conflicts, err
}

// commitDeltaToDraft commits a collection from a copy made from draft cp.DraftID into that draft
// (ADR-035 U4a), with the same merge rules as main. It writes a new manifest file and moves the
// draft's references, like a draft commit (drafts.go commitDraft). It returns the project, the
// released file ids, whether it merged, the conflicting paths and the draft's new version.
func (g *Gateway) commitDeltaToDraft(pid, keyID string, cp *projectSync, out *deltaOutcome, recs map[string]*Attachment) (*Project, []string, bool, []string, int64, error) {
	var conflicts, released []string
	var oldManifest string
	var version int64
	merged := false
	now := time.Now().Unix()
	mid, err := newHexID()
	if err != nil {
		return nil, nil, false, nil, 0, err
	}
	updated, err := g.projects.Update(keyID, pid, roleEditor, func(p *Project) error {
		i := p.draftIndex(cp.DraftID)
		if i < 0 {
			return errDraftNotFound // promoted or deleted since the copy was made
		}
		old, err := g.loadDraft(p, cp.DraftID)
		if err != nil {
			return err
		}
		merged = p.Drafts[i].Version != cp.Version
		files, _, err := g.mergeDelta(old, merged, cp, out, recs, now, keyID)
		if err != nil {
			return err
		}
		if err := g.projects.writeSnapshot(p.ID, mid, files); err != nil {
			return err
		}
		for _, fe := range files {
			p.SnapRefs[fe.FileID]++
		}
		for _, fe := range old {
			if p.SnapRefs[fe.FileID]--; p.SnapRefs[fe.FileID] <= 0 {
				delete(p.SnapRefs, fe.FileID)
			}
			released = append(released, fe.FileID)
		}
		d := &p.Drafts[i]
		oldManifest, d.ManifestID = d.ManifestID, mid
		d.Version++
		d.Files, d.Bytes, d.UpdatedAt, d.UpdatedBy = len(files), manifestBytes(files), now, keyID
		version = d.Version
		return nil
	})
	if err != nil {
		_ = os.Remove(g.projects.snapshotPath(pid, mid)) // the project still points at the old manifest
		var ce *conflictsErr
		if errors.As(err, &ce) {
			conflicts = ce.paths
		}
		return updated, nil, merged, conflicts, 0, err
	}
	if err := os.Remove(g.projects.snapshotPath(pid, oldManifest)); err != nil && !os.IsNotExist(err) {
		log.Printf("projects: could not remove old draft manifest of draft %s, project %s: %v", cp.DraftID, pid, err)
	}
	return updated, released, merged, conflicts, version, nil
}

// deltaCommitReason maps a commit error to a fixed reason code.
func deltaCommitReason(err error) string {
	if e := flowChangeErr(err); e != nil {
		return e.code
	}
	switch {
	case errors.Is(err, errProjectConflict):
		return "version_conflict"
	case errors.Is(err, errProjectLimit):
		return "project_limit"
	case errors.Is(err, errProjectInvalid):
		return "path_conflict" // two paths that differ only in case, or a file used as a folder
	case errors.Is(err, errForbiddenRole):
		return "forbidden" // the key lost its edit role meanwhile
	case errors.Is(err, errProjectNotFound):
		return "project_not_found"
	case errors.Is(err, errDraftNotFound):
		return "draft_not_found" // the draft was promoted or deleted after the copy was made
	}
	return "internal"
}

// keepRecords clears the expiry of owner's records ids (files a node sent that are about to
// be committed). It fails without changing anything when one of them is missing or foreign.
//
// SECURITY: owner-checked like every store access (CWE-639).
func (s *AttachmentStore) keepRecords(owner string, ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for _, id := range ids {
		rec := s.items[id]
		if rec == nil || rec.OwnerKeyID != owner || rec.expired(now) {
			return os.ErrNotExist
		}
	}
	old := make([]int64, len(ids))
	for i, id := range ids {
		old[i] = s.items[id].ExpiresAtUnix
		s.items[id].ExpiresAtUnix = 0
	}
	if err := s.saveLocked(); err != nil {
		for i, id := range ids {
			s.items[id].ExpiresAtUnix = old[i]
		}
		return err
	}
	return nil
}
