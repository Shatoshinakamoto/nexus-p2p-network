// drafts.go -- draft lines of a project (ADR-035 phase U1a; docs/features/project-drafts.md, design
// docs/features/universal-sandbox-and-flows-design.md section 5.2).
//
// A draft line is a working manifest that starts at one main version of a project and moves on its own: copies
// (universal, linux, windows, macos) sync their changes into it many times during a run, and only an approved
// PROMOTE turns it into the project's next main version. Main never changes while a draft moves, and no person has
// to approve each intermediate sync.
//
// Routes (all under /v1/projects/{id}, the same membership rules as the workspace):
//
//	POST   /drafts                         editor  create a draft at the current main version
//	GET    /drafts                         viewer  list drafts
//	GET    /drafts/{d}                     viewer  one draft
//	DELETE /drafts/{d}                     editor  discard a draft
//	GET    /drafts/{d}/files               viewer  list its files (?prefix=)
//	GET    /drafts/{d}/files/{path}        viewer  one file's entry, ?download=1 for the bytes
//	POST   /drafts/{d}/commit              editor  apply changes (same format as the workspace commit)
//	POST   /drafts/{d}/promote             editor  make the draft the next main version (owner for flow files)
//
// Storage: draft metadata in the project record (Project.Drafts); each draft's manifest in the project's snapshot
// folder under the draft's own random id, so deleting the project removes drafts with it. Files a draft lists are
// counted in Project.SnapRefs like snapshot files, so garbage collection never deletes a file a draft still needs.
//
// SECURITY controls:
//   - Same deny-by-default access as the workspace: non-members get 404, viewers read, editors change (OWASP API1,
//     CWE-639, NIST AC-3, AC-6).
//   - Optimistic concurrency on both sides: a draft commit names the draft version it is based on; a promote fails
//     with 409 when main moved since the draft started, so nothing on main is overwritten (CWE-362, CWE-367).
//   - Changes go through the same path grammar, cross-OS collision checks, size limits and quota as workspace
//     commits (CWE-22, CWE-178, CWE-770).
//   - A promote that changes the project's flow or instruction files (P2P-AI.md, .p2p-ai/**, AGENTS.md) needs the
//     project OWNER and an explicit "confirm_flow_change": true, so a model working through an editor key cannot
//     widen its own flow (design 6.4; CWE-15, CWE-269).
//   - Draft manifests are re-validated when read (CWE-22); every create, commit, promote and delete is logged with
//     ids only (NIST AU-2, AU-3, AU-12; CWE-532).
//   - Caps: drafts per project, changes per commit, files per project (CWE-770).
//
// Dependencies: Go standard library only.
package gateway

import (
	"errors"
	"log"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	maxProjectDrafts   = 16
	maxDraftLabelBytes = 120
)

// DraftMeta describes one draft line; its manifest lives in its own file.
type DraftMeta struct {
	ID string `json:"id"`
	// ManifestID names the file holding the current manifest. Each commit writes a NEW file and switches to it
	// under the project lock, so the file a draft points at always matches the references it holds (a failed save
	// leaves the old file and references untouched).
	ManifestID  string `json:"manifest_id"`
	Label       string `json:"label,omitempty"`
	BaseVersion int64  `json:"base_version"` // main version the draft started at
	Version     int64  `json:"version"`      // draft version, 1 at creation, +1 per commit
	Files       int    `json:"file_count"`
	Bytes       int64  `json:"bytes"`
	CreatedAt   int64  `json:"created_at"`
	CreatedBy   string `json:"created_by"`
	UpdatedAt   int64  `json:"updated_at"`
	UpdatedBy   string `json:"updated_by"`
}

var draftSubRe = regexp.MustCompile(`^/drafts/([0-9a-f]{32})(/commit|/promote|/files|/files/.+)?$`)

var errDraftNotFound = errors.New("draft not found")

// draftIndex returns the index of draft did in p.Drafts, or -1.
func (p *Project) draftIndex(did string) int {
	for i, d := range p.Drafts {
		if d.ID == did {
			return i
		}
	}
	return -1
}

// isFlowControlPath reports whether a workspace path is one of the files that steer runs (flow file forms,
// instructions, other agents' instruction files).
func isFlowControlPath(p string) bool {
	l := strings.ToLower(p)
	return l == "p2p-ai.md" || l == "agents.md" || strings.HasPrefix(l, ".p2p-ai/")
}

// flowFilesDiffer reports whether two manifests differ in any flow-control path.
func flowFilesDiffer(a, b map[string]*WorkspaceEntry) bool {
	for p, e := range a {
		if !isFlowControlPath(p) {
			continue
		}
		o, has := b[p]
		if !has || o.SHA256 != e.SHA256 {
			return true
		}
	}
	for p := range b {
		if isFlowControlPath(p) {
			if _, has := a[p]; !has {
				return true
			}
		}
	}
	return false
}

func manifestBytes(files map[string]*WorkspaceEntry) int64 {
	var n int64
	for _, e := range files {
		n += e.Size
	}
	return n
}

// handleDrafts routes /v1/projects/{id}/drafts... (called from handleProjects after authentication).
func (g *Gateway) handleDrafts(w http.ResponseWriter, r *http.Request, k *APIKey, id, sub string) *apiErr {
	m := r.Method
	if sub == "/drafts" {
		switch m {
		case http.MethodPost:
			return g.createDraft(w, r, k, id)
		case http.MethodGet:
			pr, _, err := g.projects.Get(k.ID, id)
			if err != nil {
				return projectErr(err)
			}
			data := make([]Map, 0, len(pr.Drafts))
			for i := len(pr.Drafts) - 1; i >= 0; i-- {
				data = append(data, draftResponse(pr.Drafts[i], pr.Version))
			}
			return ok(w, Map{"object": "list", "data": data})
		}
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	sm := draftSubRe.FindStringSubmatch(sub)
	if sm == nil {
		return newErr(404, "not found", "not_found")
	}
	did, rest := sm[1], sm[2]
	switch {
	case rest == "" && m == http.MethodGet:
		pr, _, err := g.projects.Get(k.ID, id)
		if err != nil {
			return projectErr(err)
		}
		i := pr.draftIndex(did)
		if i < 0 {
			return newErr(404, "draft not found", "not_found")
		}
		return ok(w, draftResponse(pr.Drafts[i], pr.Version))
	case rest == "" && m == http.MethodDelete:
		return g.deleteDraft(w, k, id, did)
	case rest == "/files" && m == http.MethodGet:
		return g.listDraftFiles(w, r, k, id, did)
	case strings.HasPrefix(rest, "/files/") && (m == http.MethodGet || m == http.MethodHead):
		return g.getDraftFile(w, r, k, id, did, strings.TrimPrefix(rest, "/files/"))
	case rest == "/commit" && m == http.MethodPost:
		return g.commitDraft(w, r, k, id, did)
	case rest == "/promote" && m == http.MethodPost:
		return g.promoteDraft(w, r, k, id, did)
	}
	return newErr(405, "method not allowed", "method_not_allowed")
}

// loadDraft reads a draft's manifest and re-validates it.
//
// SECURITY: a damaged or tampered file cannot bring an unsafe path into a promote or a download (CWE-22).
func (g *Gateway) loadDraft(pr *Project, did string) (map[string]*WorkspaceEntry, error) {
	if pr.draftIndex(did) < 0 {
		return nil, errDraftNotFound
	}
	files, err := g.projects.readSnapshot(pr.ID, pr.Drafts[pr.draftIndex(did)].ManifestID)
	if err != nil {
		return nil, err
	}
	for p, e := range files {
		if !validWorkspacePath(p) || e == nil || !fileIDRe.MatchString(e.FileID) {
			log.Printf("projects: draft %s of project %s failed validation", did, pr.ID)
			return nil, errors.New("draft is damaged")
		}
	}
	if err := checkManifestPaths(files); err != nil {
		log.Printf("projects: draft %s of project %s failed validation", did, pr.ID)
		return nil, errors.New("draft is damaged")
	}
	if files == nil {
		files = map[string]*WorkspaceEntry{}
	}
	return files, nil
}

func draftErr(err error) *apiErr {
	switch {
	case errors.Is(err, errDraftNotFound):
		return newErr(404, "draft not found", "not_found")
	case errors.Is(err, errProjectNotFound), errors.Is(err, errForbiddenRole), errors.Is(err, errProjectConflict),
		errors.Is(err, errProjectLimit), errors.Is(err, errProjectInvalid):
		return projectErr(err)
	}
	log.Printf("projects: draft operation failed: %v", err)
	return newErr(500, "draft could not be updated", "internal")
}

func (g *Gateway) createDraft(w http.ResponseWriter, r *http.Request, k *APIKey, id string) *apiErr {
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	label, _, e := boundedString(b, "label", maxDraftLabelBytes, false)
	if e != nil {
		return e
	}
	did, err := newHexID()
	if err != nil {
		return draftErr(err)
	}
	mid, err := newHexID()
	if err != nil {
		return draftErr(err)
	}
	var meta DraftMeta
	_, err = g.projects.Update(k.ID, id, roleEditor, func(p *Project) error {
		if len(p.Drafts) >= maxProjectDrafts { // SECURITY: bounded drafts (CWE-770)
			return errProjectLimit
		}
		if err := g.projects.writeSnapshot(p.ID, mid, p.Files); err != nil {
			return err
		}
		now := time.Now().Unix()
		meta = DraftMeta{ID: did, ManifestID: mid, Label: label, BaseVersion: p.Version, Version: 1, Files: len(p.Files),
			Bytes: p.bytes(), CreatedAt: now, CreatedBy: k.ID, UpdatedAt: now, UpdatedBy: k.ID}
		p.Drafts = append(p.Drafts, meta)
		for _, fe := range p.Files {
			p.SnapRefs[fe.FileID]++
		}
		return nil
	})
	if err != nil {
		_ = os.Remove(g.projects.snapshotPath(id, mid))
		return draftErr(err)
	}
	log.Printf("projects: key %s created draft %s of project %s at version %d", k.ID, did, id, meta.BaseVersion)
	send(w, 201, draftResponse(meta, meta.BaseVersion), nil)
	return nil
}

func (g *Gateway) listDraftFiles(w http.ResponseWriter, r *http.Request, k *APIKey, id, did string) *apiErr {
	pr, _, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	files, err := g.loadDraft(pr, did)
	if err != nil {
		return draftErr(err)
	}
	prefix := r.URL.Query().Get("prefix")
	if len(prefix) > maxWorkspacePathBytes {
		return newErr(400, "invalid prefix", "invalid_request")
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		if strings.HasPrefix(p, prefix) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	data := make([]Map, 0, len(paths))
	for _, p := range paths {
		data = append(data, workspaceEntryResponse(p, files[p]))
	}
	d := pr.Drafts[pr.draftIndex(did)]
	return ok(w, Map{"object": "list", "draft_id": did, "version": d.Version, "data": data})
}

func (g *Gateway) getDraftFile(w http.ResponseWriter, r *http.Request, k *APIKey, id, did, p string) *apiErr {
	if !validWorkspacePath(p) {
		return newErr(400, "invalid workspace path", "invalid_request")
	}
	pr, _, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	files, err := g.loadDraft(pr, did)
	if err != nil {
		return draftErr(err)
	}
	e, has := files[p]
	if !has {
		return newErr(404, "draft file not found", "not_found")
	}
	if r.Method == http.MethodHead || r.URL.Query().Get("download") == "1" {
		// SECURITY: the hardened download path of workspace files (attachment headers, no sniffing).
		return g.serveAttachment(w, r, pr.recordOwner(), e.FileID, false)
	}
	m := workspaceEntryResponse(p, e)
	m["draft_id"], m["version"] = did, pr.Drafts[pr.draftIndex(did)].Version
	return ok(w, m)
}

// commitDraft applies a list of changes to a draft (body: {"base_version": <draft version>, "changes": [...]}).
func (g *Gateway) commitDraft(w http.ResponseWriter, r *http.Request, k *APIKey, id, did string) *apiErr {
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	base, isNum := b["base_version"].(float64)
	if !isNum || base < 1 || base != float64(int64(base)) {
		return newErr(400, "base_version must be the draft's current version", "invalid_request")
	}
	changes, e := parseCommitChanges(b)
	if e != nil {
		return e
	}
	pr, role, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	if !roleAtLeast(role, roleEditor) {
		return projectErr(errForbiddenRole)
	}
	i := pr.draftIndex(did)
	if i < 0 {
		return newErr(404, "draft not found", "not_found")
	}
	if pr.Drafts[i].Version != int64(base) {
		return projectErr(errProjectConflict)
	}
	rollback, e := g.placeCommitFiles(k, pr, changes)
	if e != nil {
		return e
	}
	mid, err := newHexID()
	if err != nil {
		rollback()
		return draftErr(err)
	}
	var meta DraftMeta
	var released []string
	var oldManifest string
	now := time.Now().Unix()
	updated, err := g.projects.Update(k.ID, id, roleEditor, func(p *Project) error {
		i := p.draftIndex(did)
		if i < 0 {
			return errDraftNotFound
		}
		if p.Drafts[i].Version != int64(base) {
			return errProjectConflict
		}
		old, err := g.loadDraft(p, did)
		if err != nil {
			return err
		}
		files, _, err := g.applyCommitChanges(old, changes, now, k.ID)
		if err != nil {
			return err
		}
		if err := g.projects.writeSnapshot(p.ID, mid, files); err != nil {
			return err
		}
		// Move the draft's references from the old manifest to the new one.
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
		d.Files, d.Bytes, d.UpdatedAt, d.UpdatedBy = len(files), manifestBytes(files), now, k.ID
		meta = *d
		return nil
	})
	if err != nil {
		rollback()
		_ = os.Remove(g.projects.snapshotPath(id, mid)) // the project still points at the old manifest
		return draftErr(err)
	}
	if err := os.Remove(g.projects.snapshotPath(id, oldManifest)); err != nil && !os.IsNotExist(err) {
		log.Printf("projects: could not remove old draft manifest of draft %s, project %s: %v", did, id, err)
	}
	g.collectWorkspaceGarbage(updated, released)
	log.Printf("projects: key %s committed %d change(s) to draft %s of project %s (draft version %d)", k.ID, len(changes), did, id, meta.Version)
	return ok(w, draftResponse(meta, updated.Version))
}

// promoteDraft makes a draft the next main version (body: {"base_version": <main version>, "confirm_flow_change":
// bool}). base_version is optional; when given it must equal the current main version. The draft is removed.
func (g *Gateway) promoteDraft(w http.ResponseWriter, r *http.Request, k *APIKey, id, did string) *apiErr {
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	want := int64(-1)
	if v, has := b["base_version"]; has {
		f, isNum := v.(float64)
		if !isNum || f < 0 || f != float64(int64(f)) {
			return newErr(400, "base_version must be the current main version", "invalid_request")
		}
		want = int64(f)
	}
	confirm, _ := b["confirm_flow_change"].(bool)
	var (
		released []string
		meta     DraftMeta
		flowNote bool
		conflict *apiErr
	)
	updated, err := g.projects.Update(k.ID, id, roleEditor, func(p *Project) error {
		i := p.draftIndex(did)
		if i < 0 {
			return errDraftNotFound
		}
		d := p.Drafts[i]
		if want >= 0 && p.Version != want {
			return errProjectConflict
		}
		if p.Version != d.BaseVersion {
			// SECURITY: main moved since the draft started; promoting would overwrite those commits (CWE-362).
			conflict = newErr(409, "the project changed since this draft started; rebase the draft first", "version_conflict")
			return errProjectConflict
		}
		files, err := g.loadDraft(p, did)
		if err != nil {
			return err
		}
		if flowFilesDiffer(files, p.Files) {
			// SECURITY: only the owner, on purpose, may change what steers runs (CWE-15, CWE-269).
			if p.role(k.ID) != roleOwner {
				conflict = newErr(403, "this draft changes the project's flow or instruction files; only the project owner can promote it", "flow_change_needs_owner")
				return errForbiddenRole
			}
			if !confirm {
				conflict = newErr(409, "this draft changes the project's flow or instruction files; promote again with confirm_flow_change: true", "flow_change_needs_confirmation")
				return errProjectConflict
			}
			flowNote = true
		}
		if len(files) > g.projectFileLimit() {
			return errProjectLimit
		}
		// Old main entries lose their main reference; the draft's references move to main.
		for _, fe := range p.Files {
			released = append(released, fe.FileID)
		}
		for _, fe := range files {
			if p.SnapRefs[fe.FileID]--; p.SnapRefs[fe.FileID] <= 0 {
				delete(p.SnapRefs, fe.FileID)
			}
		}
		before := p.Files
		p.Files = files
		p.Version++
		p.recordVersion(VersionSourceDraft, k.ID, before, time.Now().Unix())
		meta = d
		p.Drafts = append(p.Drafts[:i:i], p.Drafts[i+1:]...)
		return nil
	})
	if err != nil {
		if conflict != nil {
			return conflict
		}
		return draftErr(err)
	}
	if err := os.Remove(g.projects.snapshotPath(id, meta.ManifestID)); err != nil && !os.IsNotExist(err) {
		log.Printf("projects: could not remove draft file %s of project %s: %v", did, id, err)
	}
	g.collectWorkspaceGarbage(updated, released)
	if flowNote {
		log.Printf("projects: key %s promoted draft %s of project %s WITH flow-file changes (version %d)", k.ID, did, id, updated.Version)
	} else {
		log.Printf("projects: key %s promoted draft %s of project %s (version %d)", k.ID, did, id, updated.Version)
	}
	return ok(w, Map{"object": "draft.promoted", "draft_id": did, "project_id": id, "version": updated.Version,
		"from_draft_version": meta.Version, "flow_changed": flowNote, "file_count": len(updated.Files), "bytes": updated.bytes()})
}

func (g *Gateway) deleteDraft(w http.ResponseWriter, k *APIKey, id, did string) *apiErr {
	var released []string
	var manifest string
	updated, err := g.projects.Update(k.ID, id, roleEditor, func(p *Project) error {
		i := p.draftIndex(did)
		if i < 0 {
			return errDraftNotFound
		}
		files, err := g.loadDraft(p, did)
		if err != nil {
			log.Printf("projects: deleting unreadable draft %s of project %s; its files stay until the project is deleted", did, p.ID)
		}
		for _, fe := range files {
			if p.SnapRefs[fe.FileID]--; p.SnapRefs[fe.FileID] <= 0 {
				delete(p.SnapRefs, fe.FileID)
			}
			released = append(released, fe.FileID)
		}
		manifest = p.Drafts[i].ManifestID
		p.Drafts = append(p.Drafts[:i:i], p.Drafts[i+1:]...)
		return nil
	})
	if err != nil {
		return draftErr(err)
	}
	if err := os.Remove(g.projects.snapshotPath(id, manifest)); err != nil && !os.IsNotExist(err) {
		log.Printf("projects: could not remove draft file %s of project %s: %v", did, id, err)
	}
	g.collectWorkspaceGarbage(updated, released)
	log.Printf("projects: key %s deleted draft %s of project %s", k.ID, did, id)
	return ok(w, Map{"id": did, "object": "draft.deleted", "deleted": true})
}

func draftResponse(d DraftMeta, mainVersion int64) Map {
	return Map{"id": d.ID, "object": "draft", "label": d.Label, "base_version": d.BaseVersion, "version": d.Version,
		"file_count": d.Files, "bytes": d.Bytes, "created_at": d.CreatedAt, "created_by": d.CreatedBy,
		"updated_at": d.UpdatedAt, "updated_by": d.UpdatedBy, "main_version": mainVersion,
		"main_moved": mainVersion != d.BaseVersion}
}
