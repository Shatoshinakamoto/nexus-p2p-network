// projects_api.go exposes projects, their versioned workspaces, snapshots, exports and
// sessions (slice C; store in projects.go; guide docs/features/projects-and-workspaces.md).
//
// Routes (all need a user API key; a project the key cannot access answers 404):
//
//	POST   /v1/projects                                 create {name, description?}          (any key)
//	GET    /v1/projects                                 list projects the key can access
//	GET    /v1/projects/{id}                            project                              (viewer)
//	PATCH  /v1/projects/{id}                            {name?, description?, members?}       (owner)
//	DELETE /v1/projects/{id}                            delete project, snapshots, files     (owner)
//	GET    /v1/projects/{id}/workspace                  manifest summary {version, ...}      (viewer)
//	GET    /v1/projects/{id}/workspace/versions[/{n}]    version history (versions.go)        (viewer)
//	GET    /v1/projects/{id}/workspace/files[?prefix=]  manifest entries                     (viewer)
//	GET    /v1/projects/{id}/workspace/files/{path}     entry metadata; ?download=1 content  (viewer)
//	POST   /v1/projects/{id}/workspace/commit           {base_version, changes[]}            (editor)
//	         each change: {path, file_id} | {path, copy_from} | {path, delete: true}
//	POST   /v1/projects/{id}/workspace/sync             copy to a node (node_workspace.go)   (editor)
//	GET    /v1/projects/{id}/workspace/sync             state of that copy                   (viewer)
//	POST   /v1/projects/{id}/workspace/sync/delta       bring the copy's changes back        (editor)
//	                                                    (node_workspace_delta.go)
//	GET    /v1/projects/{id}/workspace/tools            tools of the copy (node_workspace_tools.go) (viewer)
//	POST   /v1/projects/{id}/workspace/tools/{tool}     run a tool on the copy               (viewer: read tools,
//	                                                    editor: write tools)
//	POST   /v1/projects/{id}/mcp[?access=read|write|exec] remote MCP endpoint (mcp_endpoint.go) (viewer; write, exec: editor)
//	DELETE /v1/projects/{id}/mcp                        end an MCP session
//	GET    /v1/projects/{id}/mcp/approvals              an exec session's pending calls (Mcp-Session-Id; editor)
//	POST   /v1/projects/{id}/mcp/approvals              approve or reject one of them (mcp_exec_approvals.go)
//	POST   /v1/projects/{id}/snapshots                  {label?}                             (editor)
//	GET    /v1/projects/{id}/snapshots                  list                                 (viewer)
//	DELETE /v1/projects/{id}/snapshots/{snapshot id}    delete snapshot                      (editor)
//	GET    /v1/projects/{id}/checkpoints[?local=pending] checkpoints (commit_local.go)        (viewer)
//	GET    /v1/projects/{id}/checkpoints/{cid}/patch    a checkpoint's patch (commit_patch.go) (viewer)
//	POST   /v1/projects/{id}/checkpoints/{cid}/local    {state, commit?, note?} app's outcome  (editor)
//	POST   /v1/projects/{id}/restore                    {snapshot_id, base_version}          (editor)
//	POST   /v1/projects/{id}/exports                    {snapshot_id?, filename?} -> ZIP      (viewer)
//	POST   /v1/projects/{id}/sessions                   {title?}                             (editor)
//	GET    /v1/projects/{id}/sessions                   list                                 (viewer)
//	GET    /v1/sessions/{id}                            session and its project id           (viewer)
//
// SECURITY: see projects.go. In addition: every request body field is type- and
// length-checked; a commit can only add files the caller owns and that are available
// (CloneFor); the project owner's quota is charged for workspace bytes; workspace content is
// served through the hardened download path; security-relevant changes (members, commits,
// restores, snapshots, deletes) are logged with key and project ids only (NIST AU-2, AU-3).
//
// Dependencies: Go standard library only.
package gateway

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	projectPathRe = regexp.MustCompile(`^/v1/projects/([0-9a-f]{32})(/.*)?$`)
	snapshotSubRe = regexp.MustCompile(`^/snapshots/([0-9a-f]{32})$`)
	// checkpointPatchRe: GET /v1/projects/{id}/checkpoints/{checkpoint id}/patch (commit_patch.go).
	checkpointPatchRe     = regexp.MustCompile(`^/checkpoints/([0-9a-f]{32})/patch$`)
	sessionPathRe         = regexp.MustCompile(`^/v1/sessions/([0-9a-f]{32})$`)
	sessionMessagesPathRe = regexp.MustCompile(`^/v1/sessions/([0-9a-f]{32})/messages$`)
	memberKeyIDRe         = regexp.MustCompile(`^k[0-9a-f]{10}$`)
)

// handleProjects dispatches /v1/projects and /v1/sessions/{id}.
func (g *Gateway) handleProjects(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if g.projects == nil || g.AttachmentStore == nil {
		return newErr(503, "projects unavailable", "service_unavailable")
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	p, m := r.URL.Path, r.Method
	if s := sessionPathRe.FindStringSubmatch(p); s != nil {
		if m != http.MethodGet {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		return g.getSession(w, k, s[1])
	}
	if s := sessionMessagesPathRe.FindStringSubmatch(p); s != nil {
		return g.handleSessionMessages(w, r, k, s[1])
	}
	if p == "/v1/projects" {
		switch m {
		case http.MethodPost:
			return g.createProject(w, r, k)
		case http.MethodGet:
			list := g.projects.List(k.ID)
			data := make([]Map, 0, len(list))
			for _, pr := range list {
				data = append(data, projectResponse(pr, pr.role(k.ID)))
			}
			return ok(w, Map{"object": "list", "data": data})
		}
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	sm := projectPathRe.FindStringSubmatch(p)
	if sm == nil {
		return newErr(404, "not found", "not_found")
	}
	id, sub := sm[1], sm[2]
	// Writes are rate limited like other writes; reads are covered by the per-IP limiter.
	if m != http.MethodGet && m != http.MethodHead {
		if e := g.enforce(k); e != nil {
			return e
		}
	}
	switch {
	case sub == "/mcp":
		return g.handleMCP(w, r, k, id) // remote MCP endpoint (mcp_endpoint.go)
	case sub == "/mcp/approvals":
		return g.handleMCPApprovals(w, r, k, id) // decisions on an exec session's calls (mcp_exec_approvals.go)
	case sub == "" && m == http.MethodGet:
		pr, role, err := g.projects.Get(k.ID, id)
		if err != nil {
			return projectErr(err)
		}
		return ok(w, projectResponse(pr, role))
	case sub == "" && m == http.MethodPatch:
		return g.patchProject(w, r, k, id)
	case sub == "" && m == http.MethodDelete:
		return g.deleteProject(w, k, id)
	case sub == "/workspace" && m == http.MethodGet:
		pr, _, err := g.projects.Get(k.ID, id)
		if err != nil {
			return projectErr(err)
		}
		return ok(w, Map{"object": "workspace", "project_id": pr.ID, "version": pr.Version,
			"file_count": len(pr.Files), "bytes": pr.bytes(), "updated_at": pr.UpdatedAt})
	case (sub == "/workspace/versions" || strings.HasPrefix(sub, "/workspace/versions/")) && m == http.MethodGet:
		return g.listWorkspaceVersions(w, r, k, id, strings.TrimPrefix(sub, "/workspace/versions")) // history (versions.go, G5)
	case sub == "/workspace/files" && m == http.MethodGet:
		return g.listWorkspaceFiles(w, r, k, id)
	case strings.HasPrefix(sub, "/workspace/files/") && (m == http.MethodGet || m == http.MethodHead):
		return g.getWorkspaceFile(w, r, k, id, strings.TrimPrefix(sub, "/workspace/files/"))
	case sub == "/workspace/commit" && m == http.MethodPost:
		return g.commitWorkspace(w, r, k, id)
	case sub == "/copies" && m == http.MethodGet:
		return g.listCopies(w, k, id) // one node copy per kind (node_workspace.go, ADR-035 U1b)
	case sub == "/workspace/sync" && (m == http.MethodPost || m == http.MethodGet):
		return g.handleWorkspaceSync(w, r, k, id)
	case sub == "/workspace/sync/delta" && m == http.MethodPost:
		return g.handleWorkspaceDelta(w, r, k, id)
	case sub == "/context" || strings.HasPrefix(sub, "/context/"):
		return g.handleContext(w, r, k, id, strings.TrimPrefix(sub, "/context")) // context pool (context_pool.go)
	case sub == "/workspace/tools" && m == http.MethodGet:
		return g.listWorkspaceTools(w, r, k, id)
	case strings.HasPrefix(sub, "/workspace/tools/") && m == http.MethodPost:
		return g.runWorkspaceTool(w, r, k, id, strings.TrimPrefix(sub, "/workspace/tools/"))
	case sub == "/approval-window" || sub == "/approval-window/settings":
		return g.handleApprovalWindow(w, r, k, ip, id, strings.TrimPrefix(sub, "/approval-window"))
	case sub == "/licence":
		return g.getProjectLicence(w, r, k, id) // effective licence acceptance, read-only (licence_view.go)
	case sub == "/flow" || strings.HasPrefix(sub, "/flow/"):
		return g.handleFlow(w, r, k, id, sub) // flow file and owner flow settings (flow_api.go, ADR-035)
	case sub == "/drafts" || strings.HasPrefix(sub, "/drafts/"):
		return g.handleDrafts(w, r, k, id, sub) // draft lines (drafts.go, ADR-035)
	case sub == "/snapshots" && m == http.MethodPost:
		return g.createSnapshot(w, r, k, id)
	case sub == "/snapshots" && m == http.MethodGet:
		pr, _, err := g.projects.Get(k.ID, id)
		if err != nil {
			return projectErr(err)
		}
		data := make([]Map, 0, len(pr.Snapshots))
		for i := len(pr.Snapshots) - 1; i >= 0; i-- {
			data = append(data, snapshotResponse(pr.Snapshots[i]))
		}
		return ok(w, Map{"object": "list", "data": data})
	case sub == "/checkpoints" && m == http.MethodGet:
		return g.listCheckpoints(w, r, k, id)
	case checkpointLocalRe.MatchString(sub) && m == http.MethodPost:
		return g.reportLocalCommit(w, r, k, id, checkpointLocalRe.FindStringSubmatch(sub)[1])
	case checkpointPatchRe.MatchString(sub) && m == http.MethodGet:
		return g.checkpointPatch(w, k, id, checkpointPatchRe.FindStringSubmatch(sub)[1])
	case snapshotSubRe.MatchString(sub) && m == http.MethodDelete:
		return g.deleteSnapshot(w, k, id, snapshotSubRe.FindStringSubmatch(sub)[1])
	case sub == "/restore" && m == http.MethodPost:
		return g.restoreSnapshot(w, r, k, id)
	case sub == "/exports" && m == http.MethodPost:
		return g.exportProject(w, r, k, id)
	case sub == "/sessions" && m == http.MethodPost:
		return g.createProjectSession(w, r, k, id)
	case sub == "/sessions" && m == http.MethodGet:
		pr, _, err := g.projects.Get(k.ID, id)
		if err != nil {
			return projectErr(err)
		}
		data := make([]Map, 0, len(pr.Sessions))
		for i := len(pr.Sessions) - 1; i >= 0; i-- {
			data = append(data, sessionResponse(pr.Sessions[i], pr.ID))
		}
		return ok(w, Map{"object": "list", "data": data})
	}
	return newErr(404, "not found", "not_found")
}

// projectErr maps store errors to fixed client responses (CWE-209).
func projectErr(err error) *apiErr {
	if e := flowChangeErr(err); e != nil {
		return e
	}
	switch {
	case errors.Is(err, errProjectNotFound):
		return newErr(404, "project not found", "not_found")
	case errors.Is(err, errForbiddenRole):
		return newErr(403, "your project role does not allow this", "forbidden")
	case errors.Is(err, errProjectConflict):
		return newErr(409, "the workspace changed; reload and retry with the new version", "version_conflict")
	case errors.Is(err, errProjectLimit):
		return newErr(409, "project limit reached", "limit_reached")
	case errors.Is(err, errProjectInvalid):
		// The wrapped detail is built from validated, fixed strings and the caller's own paths.
		return newErr(400, err.Error(), "invalid_request")
	default:
		log.Printf("projects: internal error: %v", err)
		return newErr(500, "project operation failed", "internal")
	}
}

// boundedString reads an optional string field, enforcing a byte limit and refusing
// control characters (log and header injection, CWE-117, CWE-93).
func boundedString(b Map, key string, max int, required bool) (string, bool, *apiErr) {
	v, has := b[key]
	if !has || v == nil {
		if required {
			return "", false, newErr(400, key+" is required", "invalid_request")
		}
		return "", false, nil
	}
	s, isStr := v.(string)
	if !isStr || len(s) > max || !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 && r != '\n' && r != '\t' || r == 0x7f }) {
		return "", false, newErr(400, "invalid "+key, "invalid_request")
	}
	s = strings.TrimSpace(s)
	if required && s == "" {
		return "", false, newErr(400, key+" is required", "invalid_request")
	}
	return s, true, nil
}

func (g *Gateway) createProject(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	if e := g.enforce(k); e != nil {
		return e
	}
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	name, _, e := boundedString(b, "name", maxProjectNameBytes, true)
	if e != nil {
		return e
	}
	desc, _, e := boundedString(b, "description", maxProjectDescBytes, false)
	if e != nil {
		return e
	}
	pr, err := g.projects.Create(k.ID, name, desc)
	if err != nil {
		return projectErr(err)
	}
	log.Printf("projects: key %s created project %s", k.ID, pr.ID)
	send(w, 201, projectResponse(pr, roleOwner), nil)
	return nil
}

func (g *Gateway) patchProject(w http.ResponseWriter, r *http.Request, k *APIKey, id string) *apiErr {
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	name, hasName, e := boundedString(b, "name", maxProjectNameBytes, false)
	if e != nil {
		return e
	}
	if hasName && name == "" {
		return newErr(400, "name must not be empty", "invalid_request")
	}
	desc, hasDesc, e := boundedString(b, "description", maxProjectDescBytes, false)
	if e != nil {
		return e
	}
	changes := map[string]string{} // key id -> role or "" to remove
	if v, has := b["members"]; has {
		mm, isMap := v.(map[string]any)
		if !isMap || len(mm) > maxProjectMembers {
			return newErr(400, "members must be an object of key id to role", "invalid_request")
		}
		for kid, rv := range mm {
			// SECURITY: only real user key ids; never the admin key or a project pseudo-owner
			// (least privilege, NIST AC-6).
			if !memberKeyIDRe.MatchString(kid) || kid == k.ID {
				return newErr(400, "invalid member key id", "invalid_request")
			}
			switch rv {
			case nil:
				changes[kid] = ""
			case roleEditor, roleViewer:
				if g.Keys.lookup(kid) == nil {
					return newErr(400, "unknown member key id", "invalid_request")
				}
				changes[kid] = rv.(string)
			default:
				return newErr(400, "member role must be editor, viewer or null", "invalid_request")
			}
		}
	}
	pr, err := g.projects.Update(k.ID, id, roleOwner, func(p *Project) error {
		if hasName {
			p.Name = name
		}
		if hasDesc {
			p.Description = desc
		}
		for kid, role := range changes {
			if role == "" {
				delete(p.Members, kid)
			} else {
				p.Members[kid] = role
			}
		}
		if len(p.Members) > maxProjectMembers {
			return errProjectLimit
		}
		return nil
	})
	if err != nil {
		return projectErr(err)
	}
	for kid, role := range changes {
		if role == "" {
			role = "removed"
		}
		log.Printf("projects: key %s set member %s of project %s to %s", k.ID, kid, id, role)
	}
	return ok(w, projectResponse(pr, roleOwner))
}

func (g *Gateway) deleteProject(w http.ResponseWriter, k *APIKey, id string) *apiErr {
	pr, err := g.projects.Delete(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	// Delete every workspace record of the project (current and snapshot-only ones) in one
	// pass and one index write.
	owner := pr.recordOwner()
	n, _, failed := g.AttachmentStore.DeleteOwners(func(o string) bool { return o == owner })
	if failed > 0 {
		log.Printf("projects: %d record(s) of deleted project %s could not be removed; an operator purge retries them", failed, id)
	}
	log.Printf("projects: key %s deleted project %s (%d record(s))", k.ID, id, n)
	g.forgetProjectSync(id)      // and the node's copy, if one was made
	g.forgetProjectContext(id)   // and its context pool (derived data)
	g.missions.forgetProject(id) // and its experimental flags, missions and proposals (nil-safe)
	return ok(w, Map{"id": id, "object": "project.deleted", "deleted": true})
}

func (g *Gateway) listWorkspaceFiles(w http.ResponseWriter, r *http.Request, k *APIKey, id string) *apiErr {
	pr, _, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	prefix := r.URL.Query().Get("prefix")
	if len(prefix) > maxWorkspacePathBytes {
		return newErr(400, "invalid prefix", "invalid_request")
	}
	paths := make([]string, 0, len(pr.Files))
	for p := range pr.Files {
		if strings.HasPrefix(p, prefix) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	data := make([]Map, 0, len(paths))
	for _, p := range paths {
		data = append(data, workspaceEntryResponse(p, pr.Files[p]))
	}
	return ok(w, Map{"object": "list", "version": pr.Version, "data": data})
}

func (g *Gateway) getWorkspaceFile(w http.ResponseWriter, r *http.Request, k *APIKey, id, p string) *apiErr {
	if !validWorkspacePath(p) {
		return newErr(400, "invalid workspace path", "invalid_request")
	}
	pr, _, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	e, has := pr.Files[p]
	if !has {
		return newErr(404, "workspace file not found", "not_found")
	}
	if r.Method == http.MethodHead || r.URL.Query().Get("download") == "1" {
		return g.serveAttachment(w, r, pr.recordOwner(), e.FileID, false)
	}
	m := workspaceEntryResponse(p, e)
	m["version"] = pr.Version
	return ok(w, m)
}

// commitChange is one validated change of a commit. Exactly one of fileID, copyFrom and a
// delete (both empty) applies.
type commitChange struct {
	path     string
	fileID   string // source file of the caller, cloned into the project
	copyFrom string // workspace path in the base version whose record is reused
	rec      *Attachment
}

func (g *Gateway) commitWorkspace(w http.ResponseWriter, r *http.Request, k *APIKey, id string) *apiErr {
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	base, isNum := b["base_version"].(float64)
	if !isNum || base < 0 || base != float64(int64(base)) {
		return newErr(400, "base_version must be the current workspace version", "invalid_request")
	}
	changes, e := parseCommitChanges(b)
	if e != nil {
		return e
	}
	confirm, e := confirmFlowChange(b)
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
	if pr.Version != int64(base) {
		return projectErr(errProjectConflict)
	}
	rollback, e := g.placeCommitFiles(k, pr, changes)
	if e != nil {
		return e
	}
	var removed []string
	var flowNote bool
	now := time.Now().Unix()
	updated, err := g.projects.Update(k.ID, id, roleEditor, func(p *Project) error {
		if p.Version != int64(base) {
			return errProjectConflict
		}
		files, gone, err := g.applyCommitChanges(p.Files, changes, now, k.ID)
		if err != nil {
			return err
		}
		// SECURITY: only the owner, on purpose, may change what steers runs (flow_guard.go; CWE-862, CWE-269).
		// The owner's first commit into an empty project counts as confirmed: nothing steers a run there yet, and only
		// this route, never a tool or a collection, gets the exception. The owner check itself stays.
		first := p.Version == 0 && len(p.Files) == 0
		if flowNote, err = g.checkFlowChange(p, k.ID, confirm || first, files); err != nil {
			return err
		}
		before := p.Files
		p.Files = files
		p.Version++
		p.recordVersion(VersionSourceEditor, k.ID, before, now)
		removed = gone
		return nil
	})
	if err != nil {
		rollback()
		return projectErr(err)
	}
	g.collectWorkspaceGarbage(updated, removed)
	log.Printf("projects: key %s committed %d change(s) to project %s (version %d, flow files changed: %t)", k.ID, len(changes), id, updated.Version, flowNote)
	return ok(w, Map{"object": "workspace", "project_id": id, "version": updated.Version,
		"file_count": len(updated.Files), "bytes": updated.bytes()})
}

// parseCommitChanges reads and checks the "changes" list of a commit body (workspace commits and draft commits,
// drafts.go). Each change names a valid workspace path and exactly one of file_id, copy_from or delete: true.
//
// SECURITY: allow-list path grammar (CWE-22), one change per path compared the way file systems compare names
// (CWE-178), bounded count (CWE-770).
func parseCommitChanges(b Map) ([]*commitChange, *apiErr) {
	raw, isList := b["changes"].([]any)
	if !isList || len(raw) == 0 || len(raw) > maxChangesPerCommit {
		return nil, newErr(400, "changes must be a list of 1..1000 changes", "invalid_request")
	}
	changes := make([]*commitChange, 0, len(raw))
	seen := map[string]bool{}
	for _, item := range raw {
		c, isMap := item.(map[string]any)
		if !isMap {
			return nil, newErr(400, "each change must be an object", "invalid_request")
		}
		p, _ := c["path"].(string)
		if !validWorkspacePath(p) {
			return nil, newErr(400, "invalid workspace path", "invalid_request")
		}
		// SECURITY: one change per path, compared the way file systems compare names (CWE-178).
		if seen[portableFoldKey(p)] {
			return nil, newErr(400, "a path appears twice in one commit", "invalid_request")
		}
		seen[portableFoldKey(p)] = true
		fid, hasFile := c["file_id"].(string)
		from, hasFrom := c["copy_from"].(string)
		del, _ := c["delete"].(bool)
		switch {
		case hasFile && !hasFrom && !del && fileIDRe.MatchString(fid):
			changes = append(changes, &commitChange{path: p, fileID: fid})
		case hasFrom && !hasFile && !del && validWorkspacePath(from):
			changes = append(changes, &commitChange{path: p, copyFrom: from})
		case !hasFile && !hasFrom && del:
			changes = append(changes, &commitChange{path: p})
		default:
			return nil, newErr(400, "each change needs exactly one of file_id, copy_from or delete: true", "invalid_request")
		}
	}
	return changes, nil
}

// placeCommitFiles copies the caller's files named by file_id changes into the project as new, independent records
// (owned by the project's pseudo-owner) and sets c.rec. The returned rollback deletes them again when the commit
// fails later.
//
// SECURITY: the caller's own file must exist and be ready (not quarantined); the bytes are charged to the project
// owner's quota (CWE-770).
func (g *Gateway) placeCommitFiles(k *APIKey, pr *Project, changes []*commitChange) (func(), *apiErr) {
	owner := pr.recordOwner()
	var created []*Attachment
	rollback := func() {
		for _, a := range created {
			_ = g.AttachmentStore.Delete(owner, a.ID)
		}
	}
	var added int64
	for _, c := range changes {
		if c.fileID == "" {
			continue
		}
		rec, err := g.AttachmentStore.CloneFor(k.ID, c.fileID, AttachmentMeta{Owner: owner, Filename: path.Base(c.path),
			Purpose: "workspace", Source: projectSourceWorkspace})
		if err != nil {
			rollback()
			if errors.Is(err, ErrAttachmentNotReady) {
				return nil, newErr(409, "a file is not available (quarantined or rejected)", "attachment_not_ready")
			}
			return nil, newErr(404, "file not found", "not_found")
		}
		created = append(created, rec)
		c.rec = rec
		added += rec.Size
	}
	// SECURITY: workspace bytes are charged to the project owner (CWE-770). The new records
	// are already stored, so the owner's usage includes them; over quota rolls them back.
	if added > 0 && g.ownerUsedBytes(pr.OwnerKeyID) > g.Cfg.UploadOwnerQuotaBytes {
		rollback()
		e := newErr(429, "the project owner's storage quota is exceeded", "quota_exceeded")
		e.retry = 60
		return nil, e
	}
	return rollback, nil
}

// applyCommitChanges returns base with the changes applied (base is not modified) and the file ids the old entries
// held. copy_from sources come from base, so the order of changes does not matter (a move is a copy_from plus a
// delete of the old path). Records are immutable, so two paths may share one; garbage collection counts uses.
//
// SECURITY: bounded size and the cross-OS path checks on the result (CWE-770, CWE-22, CWE-178).
func (g *Gateway) applyCommitChanges(base map[string]*WorkspaceEntry, changes []*commitChange, now int64, keyID string) (map[string]*WorkspaceEntry, []string, error) {
	files := make(map[string]*WorkspaceEntry, len(base)+len(changes))
	for fp, fe := range base {
		files[fp] = fe
	}
	var gone []string
	for _, c := range changes {
		old, existed := files[c.path]
		if c.copyFrom != "" {
			src, has := base[c.copyFrom]
			if !has {
				return nil, nil, errProjectInvalidf("copy_from path %q is not in the workspace", c.copyFrom)
			}
			if existed {
				gone = append(gone, old.FileID)
			}
			cp := *src
			cp.UpdatedAt, cp.UpdatedBy = now, keyID
			files[c.path] = &cp
			continue
		}
		if c.rec == nil {
			if !existed {
				return nil, nil, errProjectInvalidf("path %q is not in the workspace", c.path)
			}
			delete(files, c.path)
			gone = append(gone, old.FileID)
			continue
		}
		if existed {
			gone = append(gone, old.FileID)
		}
		files[c.path] = &WorkspaceEntry{FileID: c.rec.ID, Size: c.rec.Size, SHA256: c.rec.SHA256,
			MediaType: c.rec.ContentType, UpdatedAt: now, UpdatedBy: keyID}
	}
	if len(files) > g.projectFileLimit() { // SECURITY: bounded project size (CWE-770)
		return nil, nil, errProjectLimit
	}
	if err := checkManifestPaths(files); err != nil {
		return nil, nil, err
	}
	return files, gone, nil
}

// errSnapshotUnavailable carries a snapshot read failure out of a store update; the
// caller answers with the specific error loadSnapshot produced.
var errSnapshotUnavailable = errors.New("snapshot unavailable")

// errProjectInvalidf wraps errProjectInvalid with a client-safe detail.
func errProjectInvalidf(format string, args ...any) error {
	return &projectInvalidErr{msg: fmt.Sprintf(format, args...)}
}

type projectInvalidErr struct{ msg string }

func (e *projectInvalidErr) Error() string { return e.msg }
func (e *projectInvalidErr) Unwrap() error { return errProjectInvalid }

// collectWorkspaceGarbage deletes records no longer referenced by the current manifest or
// any snapshot of the project.
func (g *Gateway) collectWorkspaceGarbage(p *Project, candidates []string) {
	if len(candidates) == 0 {
		return
	}
	inUse := make(map[string]bool, len(p.Files))
	for _, e := range p.Files {
		inUse[e.FileID] = true
	}
	for _, id := range candidates {
		if !inUse[id] && p.SnapRefs[id] == 0 {
			_ = g.AttachmentStore.Delete(p.recordOwner(), id)
		}
	}
}

func (g *Gateway) createSnapshot(w http.ResponseWriter, r *http.Request, k *APIKey, id string) *apiErr {
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	label, _, e := boundedString(b, "label", maxSnapshotLabelBytes, false)
	if e != nil {
		return e
	}
	meta, err := g.saveSnapshot(k.ID, id, SnapshotMeta{Label: label}, -1)
	if err != nil {
		return projectErr(err)
	}
	log.Printf("projects: key %s created snapshot %s of project %s (version %d)", k.ID, meta.ID, id, meta.Version)
	send(w, 201, snapshotResponse(meta), nil)
	return nil
}

// saveSnapshot keeps the project's current manifest as a snapshot described by base (Label, and for a checkpoint
// Kind, Message, Prev), as key keyID with the editor role. When version >= 0 the project must still be at that
// version (a checkpoint names the version it saves), else errProjectConflict. For a checkpoint without Prev, the
// newest checkpoint so far is filled in.
//
// SECURITY: role and limits are checked under the store lock (NIST AC-3, CWE-770, CWE-362).
func (g *Gateway) saveSnapshot(keyID, id string, base SnapshotMeta, version int64) (SnapshotMeta, error) {
	return g.saveSnapshotIf(keyID, id, base, version, nil)
}

// errSnapshotSkipped: saveSnapshotIf's condition said no; nothing was written.
var errSnapshotSkipped = errors.New("snapshot not needed")

// saveSnapshotIf is saveSnapshot that first asks cond (under the project's lock, so two callers cannot both pass a
// check-then-act race, CWE-367); cond false returns errSnapshotSkipped.
func (g *Gateway) saveSnapshotIf(keyID, id string, base SnapshotMeta, version int64, cond func(*Project) bool) (SnapshotMeta, error) {
	sid, err := newHexID()
	if err != nil {
		return SnapshotMeta{}, err
	}
	var meta SnapshotMeta
	_, err = g.projects.Update(keyID, id, roleEditor, func(p *Project) error {
		if version >= 0 && p.Version != version {
			return errProjectConflict
		}
		if cond != nil && !cond(p) {
			return errSnapshotSkipped
		}
		if len(p.Snapshots) >= maxProjectSnapshots {
			return errProjectLimit
		}
		if err := g.projects.writeSnapshot(p.ID, sid, p.Files); err != nil {
			return err
		}
		meta = base
		meta.ID, meta.Version, meta.Files, meta.Bytes = sid, p.Version, len(p.Files), p.bytes()
		meta.CreatedAt, meta.CreatedBy = time.Now().Unix(), keyID
		if meta.Kind == snapshotKindCheckpoint && meta.Prev == "" {
			for i := len(p.Snapshots) - 1; i >= 0; i-- {
				if p.Snapshots[i].Kind == snapshotKindCheckpoint {
					meta.Prev = p.Snapshots[i].ID
					break
				}
			}
		}
		p.Snapshots = append(p.Snapshots, meta)
		for _, fe := range p.Files {
			p.SnapRefs[fe.FileID]++
		}
		return nil
	})
	return meta, err
}

// loadSnapshot reads a snapshot listed in the project and re-validates it.
//
// SECURITY: snapshot files are re-checked on read (paths, ids, collisions), so a damaged or
// tampered file cannot inject an unsafe path into a restore or an export (CWE-22).
func (g *Gateway) loadSnapshot(pr *Project, sid string) (map[string]*WorkspaceEntry, *apiErr) {
	if !pr.hasSnapshot(sid) {
		return nil, newErr(404, "snapshot not found", "not_found")
	}
	files, err := g.projects.readSnapshot(pr.ID, sid)
	if err != nil {
		return nil, projectErr(err)
	}
	for p, e := range files {
		if !validWorkspacePath(p) || e == nil || !fileIDRe.MatchString(e.FileID) {
			log.Printf("projects: snapshot %s of project %s failed validation", sid, pr.ID)
			return nil, newErr(500, "snapshot is damaged", "internal")
		}
	}
	if checkManifestPaths(files) != nil {
		return nil, newErr(500, "snapshot is damaged", "internal")
	}
	return files, nil
}

func (g *Gateway) restoreSnapshot(w http.ResponseWriter, r *http.Request, k *APIKey, id string) *apiErr {
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	sid, _ := b["snapshot_id"].(string)
	base, isNum := b["base_version"].(float64)
	if !projectIDRe.MatchString(sid) || !isNum || base < 0 || base != float64(int64(base)) {
		return newErr(400, "snapshot_id and base_version are required", "invalid_request")
	}
	confirm, e := confirmFlowChange(b)
	if e != nil {
		return e
	}
	var removed []string
	var ae *apiErr
	var flowNote bool
	updated, err := g.projects.Update(k.ID, id, roleEditor, func(p *Project) error {
		if p.Version != int64(base) {
			return errProjectConflict
		}
		// SECURITY: the snapshot is read and validated under the store lock, so a concurrent
		// snapshot delete (which collects records) cannot slip in between the read and the
		// manifest change and leave the manifest pointing at deleted records.
		files, e := g.loadSnapshot(p, sid)
		if e != nil {
			ae = e
			return errSnapshotUnavailable
		}
		// SECURITY: going back to an older flow or instruction file changes what steers runs too (flow_guard.go).
		var ferr error
		if flowNote, ferr = g.checkFlowChange(p, k.ID, confirm, files); ferr != nil {
			return ferr
		}
		keep := map[string]bool{}
		for _, fe := range files {
			keep[fe.FileID] = true
		}
		for _, fe := range p.Files {
			if !keep[fe.FileID] {
				removed = append(removed, fe.FileID)
			}
		}
		before := p.Files
		p.Files = files
		p.Version++
		p.recordVersion(VersionSourceRestore, k.ID, before, time.Now().Unix())
		return nil
	})
	if ae != nil {
		return ae
	}
	if err != nil {
		return projectErr(err)
	}
	g.collectWorkspaceGarbage(updated, removed)
	log.Printf("projects: key %s restored snapshot %s of project %s (version %d, flow files changed: %t)", k.ID, sid, id, updated.Version, flowNote)
	return ok(w, Map{"object": "workspace", "project_id": id, "version": updated.Version,
		"file_count": len(updated.Files), "bytes": updated.bytes(), "restored_from": sid})
}

// deleteSnapshot removes a snapshot (editor) and releases its hold on workspace records.
//
// SECURITY: the reference counts are decremented under the store lock and records are only
// collected when neither the current manifest nor any remaining snapshot lists them, so
// deleting a snapshot never removes bytes another version still needs (NIST SI-7). A
// damaged snapshot file can still be deleted; its records are then kept until the project
// is deleted (fail safe: no data is removed on uncertain information).
func (g *Gateway) deleteSnapshot(w http.ResponseWriter, k *APIKey, id, sid string) *apiErr {
	var released []string
	updated, err := g.projects.Update(k.ID, id, roleEditor, func(p *Project) error {
		idx := -1
		for i, s := range p.Snapshots {
			if s.ID == sid {
				idx = i
			}
		}
		if idx < 0 {
			return errProjectNotFound
		}
		files, ae := g.loadSnapshot(p, sid)
		if ae != nil {
			log.Printf("projects: deleting unreadable snapshot %s of project %s; its files stay until the project is deleted", sid, p.ID)
		}
		for _, fe := range files {
			if p.SnapRefs[fe.FileID]--; p.SnapRefs[fe.FileID] <= 0 {
				delete(p.SnapRefs, fe.FileID)
			}
			released = append(released, fe.FileID)
		}
		p.Snapshots = append(p.Snapshots[:idx:idx], p.Snapshots[idx+1:]...)
		return nil
	})
	if err != nil {
		if errors.Is(err, errProjectNotFound) {
			// Either the project or the snapshot: both answer the same 404 (CWE-204).
			return newErr(404, "snapshot not found", "not_found")
		}
		return projectErr(err)
	}
	// The manifest file goes only after the project no longer lists it; a failure leaves an
	// unlisted file that nothing reads.
	if err := os.Remove(g.projects.snapshotPath(id, sid)); err != nil && !os.IsNotExist(err) {
		log.Printf("projects: could not remove snapshot file %s of project %s: %v", sid, id, err)
	}
	g.collectWorkspaceGarbage(updated, released)
	log.Printf("projects: key %s deleted snapshot %s of project %s", k.ID, sid, id)
	return ok(w, Map{"id": sid, "object": "snapshot.deleted", "deleted": true})
}

func (g *Gateway) exportProject(w http.ResponseWriter, r *http.Request, k *APIKey, id string) *apiErr {
	if g.uploads == nil {
		return newErr(503, "exports unavailable", "service_unavailable")
	}
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	pr, _, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	files := pr.Files
	if v, has := b["snapshot_id"]; has {
		sid, _ := v.(string)
		if !projectIDRe.MatchString(sid) {
			return newErr(400, "invalid snapshot_id", "invalid_request")
		}
		var ae *apiErr
		if files, ae = g.loadSnapshot(pr, sid); ae != nil {
			return ae
		}
	}
	if len(files) == 0 {
		return newErr(400, "the workspace is empty", "invalid_request")
	}
	if len(files) > g.Cfg.ExportMaxFiles {
		return newErr(400, "too many files for one export (GATEWAY_EXPORT_MAX_FILES)", "invalid_request")
	}
	name := pr.Name
	if v, has := b["filename"]; has {
		s, isStr := v.(string)
		if !isStr {
			return newErr(400, "invalid filename", "invalid_request")
		}
		name = s
	}
	name, _ = safeAttachmentFilename(name)
	if name == "" {
		name = "project"
	}
	if !strings.EqualFold(path.Ext(name), ".zip") {
		name += ".zip"
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	recs := make([]*Attachment, 0, len(paths))
	disk := make([]string, 0, len(paths))
	var total int64
	for _, p := range paths {
		dp, rec, err := g.AttachmentStore.ContentPath(pr.recordOwner(), files[p].FileID)
		if errors.Is(err, ErrAttachmentNotReady) {
			return newErr(409, "a workspace file is not available (quarantined or rejected)", "attachment_not_ready")
		}
		if err != nil {
			log.Printf("projects: workspace record %s of project %s is missing", files[p].FileID, pr.ID)
			return newErr(500, "workspace file missing", "internal")
		}
		recs, disk = append(recs, rec), append(disk, dp)
		total += rec.Size
	}
	return g.runExport(w, k, recs, disk, paths, name, total, pr.ID)
}

func (g *Gateway) createProjectSession(w http.ResponseWriter, r *http.Request, k *APIKey, id string) *apiErr {
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	title, _, e := boundedString(b, "title", maxSessionTitleBytes, false)
	if e != nil {
		return e
	}
	sid, err := newHexID()
	if err != nil {
		return projectErr(err)
	}
	ss := ProjectSession{ID: sid, Title: title, CreatedAt: time.Now().Unix(), CreatedBy: k.ID}
	if _, err := g.projects.Update(k.ID, id, roleEditor, func(p *Project) error {
		if len(p.Sessions) >= maxProjectSessions {
			return errProjectLimit
		}
		p.Sessions = append(p.Sessions, ss)
		return nil
	}); err != nil {
		return projectErr(err)
	}
	send(w, 201, sessionResponse(ss, id), nil)
	return nil
}

func (g *Gateway) getSession(w http.ResponseWriter, k *APIKey, sid string) *apiErr {
	pid := g.projects.SessionProject(sid)
	if pid == "" {
		return newErr(404, "session not found", "not_found")
	}
	pr, _, err := g.projects.Get(k.ID, pid)
	if err != nil {
		return newErr(404, "session not found", "not_found")
	}
	for _, ss := range pr.Sessions {
		if ss.ID == sid {
			return ok(w, sessionResponse(ss, pid))
		}
	}
	return newErr(404, "session not found", "not_found")
}

// projectResponse is the client view of a project. Member lists are shown to the owner only.
func projectResponse(p *Project, role string) Map {
	m := Map{"id": p.ID, "object": "project", "name": p.Name, "description": p.Description, "role": role,
		"owner_key_id": p.OwnerKeyID, "version": p.Version, "file_count": len(p.Files), "bytes": p.bytes(),
		"snapshot_count": len(p.Snapshots), "session_count": len(p.Sessions), "created_at": p.CreatedAt, "updated_at": p.UpdatedAt}
	if role == roleOwner {
		members := Map{}
		for kid, r := range p.Members {
			members[kid] = r
		}
		m["members"] = members
	}
	return m
}

func workspaceEntryResponse(p string, e *WorkspaceEntry) Map {
	return Map{"path": p, "object": "workspace.file", "bytes": e.Size, "sha256": e.SHA256, "mime_type": e.MediaType,
		"updated_at": e.UpdatedAt, "updated_by": e.UpdatedBy}
}

func snapshotResponse(s SnapshotMeta) Map {
	m := Map{"id": s.ID, "object": "snapshot", "version": s.Version, "label": s.Label, "file_count": s.Files,
		"bytes": s.Bytes, "created_at": s.CreatedAt, "created_by": s.CreatedBy}
	if s.Kind != "" {
		m["kind"], m["message"] = s.Kind, s.Message
		if s.Prev != "" {
			m["prev"] = s.Prev
		}
		if s.Local != "" {
			m["local"] = Map{"state": s.Local, "commit": s.LocalCommit, "note": s.LocalNote, "at": s.LocalAt, "by": s.LocalBy}
		}
	}
	return m
}

func sessionResponse(s ProjectSession, projectID string) Map {
	return Map{"id": s.ID, "object": "session", "project_id": projectID, "title": s.Title, "created_at": s.CreatedAt,
		"created_by": s.CreatedBy}
}
