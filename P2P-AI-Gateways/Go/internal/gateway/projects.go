// projects.go is the durable store for projects: owner and member ACLs, the versioned
// workspace manifest (path -> immutable file record), immutable snapshots and chat sessions
// (slice C of docs/features/files-workspaces-agents-mcp-design.md, decision D7; user guide
// docs/features/projects-and-workspaces.md).
//
// Data model: a project's workspace is a manifest mapping validated relative paths to file
// records in the attachment store. Those records belong to the pseudo-owner
// "project:<id>", which no API key can ever be (key ids are "k<hex>" or "admin-root"), so a
// user cannot read, change or delete a workspace file through /v1/files; only project routes
// reach them, after the membership check. Records are immutable: a commit replaces a
// manifest entry with a new record and never rewrites bytes in place.
//
// Storage: <GATEWAY_WORKSPACE_DIR>/projects/<id>.json (project, current manifest, snapshot
// list, sessions, draft list) and <id>.snapshots/<snapshot id>.json (one manifest per snapshot, and one per draft
// line under the draft's manifest id, drafts.go), all
// written atomically and owner-only.
//
// SECURITY controls:
//   - Deny by default: a key that is not the owner or a member sees 404 for the project
//     (OWASP API1, CWE-639). Roles: viewer (read), editor (commit, snapshot, restore,
//     sessions), owner (settings, members, delete) (NIST AC-3, AC-6).
//   - Workspace paths are validated against an allow-list grammar (relative, no "..", no
//     empty segments, no backslash, colon, control characters, Windows device names or
//     trailing dots/spaces) and are unique ignoring case, so a manifest can always be
//     materialized safely on Linux, macOS and Windows nodes (CWE-22, CWE-41, CWE-178).
//   - Optimistic concurrency: a commit or restore names the version it is based on and
//     fails with a conflict if the project moved on, so nothing is overwritten silently.
//   - Caps on projects per key, members, files, snapshots, sessions and changes per commit
//     (CWE-770).
//   - Files referenced by a snapshot are kept until the project is deleted; others are
//     garbage collected when no manifest refers to them.
//
// Dependencies: Go standard library only.
package gateway

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Project limits (documented in docs/features/projects-and-workspaces.md).
const (
	maxProjectsPerKey      = 100
	maxProjectMembers      = 50
	maxProjectFiles        = 10000 // standard; the "large" context pool preset raises it (projectFileLimit)
	maxProjectSnapshots    = 50
	maxProjectSessions     = 1000
	maxChangesPerCommit    = 1000
	maxWorkspacePathBytes  = 512
	maxWorkspacePathDepth  = 32
	maxProjectNameBytes    = 128
	maxProjectDescBytes    = 2048
	maxSnapshotLabelBytes  = 128
	maxSessionTitleBytes   = 256
	projectOwnerPrefix     = "project:"
	roleOwner, roleEditor  = "owner", "editor"
	roleViewer             = "viewer"
	projectSourceWorkspace = "workspace"
)

// Errors from the project store, mapped to fixed HTTP responses by projects_api.go.
var (
	errProjectNotFound = errors.New("project not found")
	errProjectConflict = errors.New("version conflict")
	errProjectLimit    = errors.New("project limit reached")
	errProjectInvalid  = errors.New("invalid project request")
)

// WorkspaceEntry is one manifest entry.
type WorkspaceEntry struct {
	FileID    string `json:"file_id"`
	Size      int64  `json:"bytes"`
	SHA256    string `json:"sha256"`
	MediaType string `json:"mime_type"`
	UpdatedAt int64  `json:"updated_at"`
	UpdatedBy string `json:"updated_by"`
}

// SnapshotMeta describes an immutable snapshot; its manifest is stored in its own file.
type SnapshotMeta struct {
	ID        string `json:"id"`
	Version   int64  `json:"version"`
	Label     string `json:"label,omitempty"`
	Files     int    `json:"file_count"`
	Bytes     int64  `json:"bytes"`
	CreatedAt int64  `json:"created_at"`
	CreatedBy string `json:"created_by"`
	// Checkpoints (git_commit, commit_tools.go): Kind "checkpoint", the full Message (the Label is its first line)
	// and the previous checkpoint's id. Plain snapshots leave them empty; older files have none.
	Kind    string `json:"kind,omitempty"`
	Message string `json:"message,omitempty"`
	Prev    string `json:"prev,omitempty"`
	// Local commit (git_commit mode "local", commit_local.go): "pending" until the person's app reports
	// committed (with the commit id), rejected or failed; when, by which key, and the app's short note.
	Local       string `json:"local,omitempty"`
	LocalCommit string `json:"local_commit,omitempty"`
	LocalNote   string `json:"local_note,omitempty"`
	LocalAt     int64  `json:"local_at,omitempty"`
	LocalBy     string `json:"local_by,omitempty"`
}

// ProjectSession is a conversation within a project (history arrives with agent runs).
type ProjectSession struct {
	ID        string `json:"id"`
	Title     string `json:"title,omitempty"`
	CreatedAt int64  `json:"created_at"`
	CreatedBy string `json:"created_by"`
}

// Project is the persisted project record.
type Project struct {
	ID          string                     `json:"id"`
	OwnerKeyID  string                     `json:"owner_key_id"`
	Name        string                     `json:"name"`
	Description string                     `json:"description,omitempty"`
	Members     map[string]string          `json:"members"` // key id -> editor | viewer
	Version     int64                      `json:"version"`
	Files       map[string]*WorkspaceEntry `json:"files"`
	Snapshots   []SnapshotMeta             `json:"snapshots"`
	SnapRefs    map[string]int             `json:"snapshot_refs"` // file id -> snapshots that list it
	Sessions    []ProjectSession           `json:"sessions"`
	// Versions is the bounded workspace version history (versions.go, G5); nil for projects older than the feature.
	Versions []VersionMeta `json:"versions,omitempty"`
	// Drafts are the project's draft lines (drafts.go, ADR-035); their files are counted in SnapRefs.
	Drafts []DraftMeta `json:"drafts,omitempty"`
	// Flow holds the owner's flow settings (flow_api.go); nil means the safe defaults.
	Flow *FlowSettings `json:"flow,omitempty"`
	// ApprovalWindow is the owner's approval-window setting (approval_window.go, ADR-060 B3); nil = owner and editors.
	ApprovalWindow *ApprovalWindowSettings `json:"approval_window,omitempty"`
	CreatedAt      int64                   `json:"created_at"`
	UpdatedAt      int64                   `json:"updated_at"`
}

// recordOwner is the pseudo-owner of this project's workspace file records.
func (p *Project) recordOwner() string { return projectOwnerPrefix + p.ID }

// role returns the caller's role, or "" when the caller has no access.
func (p *Project) role(keyID string) string {
	if keyID == p.OwnerKeyID {
		return roleOwner
	}
	return p.Members[keyID]
}

// hasSnapshot reports whether the project still lists the snapshot.
func (p *Project) hasSnapshot(sid string) bool {
	for _, s := range p.Snapshots {
		if s.ID == sid {
			return true
		}
	}
	return false
}

// bytes is the total size of the current manifest.
func (p *Project) bytes() int64 {
	var n int64
	for _, e := range p.Files {
		n += e.Size
	}
	return n
}

// roleAtLeast reports whether have grants at least want.
func roleAtLeast(have, want string) bool {
	rank := map[string]int{roleViewer: 1, roleEditor: 2, roleOwner: 3}
	return rank[have] >= rank[want] && rank[want] > 0
}

// ProjectStore holds all projects in memory and persists each one to its own file.
type ProjectStore struct {
	dir      string
	mu       sync.Mutex
	projects map[string]*Project
	sessions map[string]string // session id -> project id
}

var projectIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// NewProjectStore loads every project under dir (created 0700).
//
// SECURITY: a corrupt project file stops start-up rather than silently dropping a project
// and its ACL (fail closed, CWE-636).
func NewProjectStore(dir string) (*ProjectStore, error) {
	dir = filepath.Clean(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating project dir: %w", err)
	}
	s := &ProjectStore{dir: dir, projects: map[string]*Project{}, sessions: map[string]string{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		id := strings.TrimSuffix(name, ".json")
		if e.IsDir() || id == name || !projectIDRe.MatchString(id) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("reading project %s: %w", id, err)
		}
		var p Project
		if err := json.Unmarshal(data, &p); err != nil || p.ID != id {
			return nil, fmt.Errorf("invalid project file %s", name)
		}
		p.normalize()
		s.projects[id] = &p
		for _, ss := range p.Sessions {
			s.sessions[ss.ID] = id
		}
	}
	return s, nil
}

// normalize replaces nil maps after decoding.
func (p *Project) normalize() {
	if p.Members == nil {
		p.Members = map[string]string{}
	}
	if p.Files == nil {
		p.Files = map[string]*WorkspaceEntry{}
	}
	if p.SnapRefs == nil {
		p.SnapRefs = map[string]int{}
	}
}

// saveLocked writes one project atomically (0600).
func (s *ProjectStore) saveLocked(p *Project) error {
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(s.dir, p.ID+".json"), data)
}

// clone deep-copies a project for callers.
func (p *Project) clone() *Project {
	cp := *p
	cp.Members = make(map[string]string, len(p.Members))
	for k, v := range p.Members {
		cp.Members[k] = v
	}
	cp.Files = make(map[string]*WorkspaceEntry, len(p.Files))
	for k, v := range p.Files {
		e := *v
		cp.Files[k] = &e
	}
	cp.Snapshots = append([]SnapshotMeta(nil), p.Snapshots...)
	cp.SnapRefs = make(map[string]int, len(p.SnapRefs))
	for k, v := range p.SnapRefs {
		cp.SnapRefs[k] = v
	}
	cp.Sessions = append([]ProjectSession(nil), p.Sessions...)
	cp.Drafts = append([]DraftMeta(nil), p.Drafts...)
	if p.Flow != nil {
		cp.Flow = p.Flow.clone()
	}
	return &cp
}

func newHexID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// Create makes a project owned by owner.
func (s *ProjectStore) Create(owner, name, desc string) (*Project, error) {
	id, err := newHexID()
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	p := &Project{ID: id, OwnerKeyID: owner, Name: name, Description: desc, CreatedAt: now, UpdatedAt: now}
	p.normalize()
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, o := range s.projects {
		if o.OwnerKeyID == owner {
			n++
		}
	}
	if n >= maxProjectsPerKey {
		return nil, errProjectLimit
	}
	if err := s.saveLocked(p); err != nil {
		return nil, err
	}
	s.projects[id] = p
	return p.clone(), nil
}

// Get returns a copy of the project and the caller's role, or errProjectNotFound when the
// caller has no access (indistinguishable from a missing project).
func (s *ProjectStore) Get(keyID, id string) (*Project, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, role := s.accessLocked(keyID, id)
	if p == nil {
		return nil, "", errProjectNotFound
	}
	return p.clone(), role, nil
}

func (s *ProjectStore) accessLocked(keyID, id string) (*Project, string) {
	if !projectIDRe.MatchString(id) {
		return nil, ""
	}
	p, ok := s.projects[id]
	if !ok {
		return nil, ""
	}
	role := p.role(keyID)
	if role == "" {
		return nil, ""
	}
	return p, role
}

// List returns copies of the projects the key can access, newest first.
func (s *ProjectStore) List(keyID string) []*Project {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Project
	for _, p := range s.projects {
		if p.role(keyID) != "" {
			out = append(out, p.clone())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt || (out[i].CreatedAt == out[j].CreatedAt && out[i].ID > out[j].ID)
	})
	return out
}

// Update runs fn on the live project under the store lock when the caller has at least
// want, then persists it. fn must validate its own changes and leave p unchanged on error.
func (s *ProjectStore) Update(keyID, id, want string, fn func(p *Project) error) (*Project, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, role := s.accessLocked(keyID, id)
	if p == nil {
		return nil, errProjectNotFound
	}
	if !roleAtLeast(role, want) {
		return nil, errForbiddenRole
	}
	backup := p.clone()
	if err := fn(p); err != nil {
		*p = *backup
		return nil, err
	}
	p.UpdatedAt = time.Now().Unix()
	if err := s.saveLocked(p); err != nil {
		*p = *backup
		return nil, err
	}
	for _, ss := range p.Sessions {
		s.sessions[ss.ID] = p.ID
	}
	return p.clone(), nil
}

// errForbiddenRole means the caller can see the project but lacks the role for the action.
var errForbiddenRole = errors.New("insufficient project role")

// Delete removes a project and its snapshot files (owner only). The caller deletes the
// workspace file records.
func (s *ProjectStore) Delete(keyID, id string) (*Project, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, role := s.accessLocked(keyID, id)
	if p == nil {
		return nil, errProjectNotFound
	}
	if role != roleOwner {
		return nil, errForbiddenRole
	}
	if err := os.Remove(filepath.Join(s.dir, id+".json")); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	_ = os.RemoveAll(filepath.Join(s.dir, id+".snapshots"))
	_ = os.RemoveAll(filepath.Join(s.dir, id+".sessions"))
	delete(s.projects, id)
	for _, ss := range p.Sessions {
		delete(s.sessions, ss.ID)
	}
	return p, nil
}

// SessionProject returns the project id of a session id.
func (s *ProjectStore) SessionProject(sessionID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[sessionID]
}

// OwnerProjects lists the ids of the projects owned by owner (for quota accounting).
func (s *ProjectStore) OwnerProjects(owner string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for id, p := range s.projects {
		if p.OwnerKeyID == owner {
			out = append(out, id)
		}
	}
	return out
}

// All returns copies of every project, newest first (operator views only).
func (s *ProjectStore) All() []*Project {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Project, 0, len(s.projects))
	for _, p := range s.projects {
		out = append(out, p.clone())
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt || (out[i].CreatedAt == out[j].CreatedAt && out[i].ID > out[j].ID)
	})
	return out
}

// Transfer makes newOwner the owner of project id (operator action, no role check). The
// previous owner loses access unless re-added; newOwner stops being a member. It returns
// the updated project and the previous owner.
//
// SECURITY: the caller must have checked that the operator is authenticated and that
// newOwner is an existing user key (NIST AC-2, AC-6).
func (s *ProjectStore) Transfer(id, newOwner string) (*Project, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.projects[id]
	if !projectIDRe.MatchString(id) || !ok {
		return nil, "", errProjectNotFound
	}
	n := 0
	for _, o := range s.projects {
		if o.OwnerKeyID == newOwner {
			n++
		}
	}
	if p.OwnerKeyID != newOwner && n >= maxProjectsPerKey {
		return nil, "", errProjectLimit
	}
	backup := p.clone()
	prev := p.OwnerKeyID
	p.OwnerKeyID = newOwner
	delete(p.Members, newOwner)
	p.UpdatedAt = time.Now().Unix()
	if err := s.saveLocked(p); err != nil {
		*p = *backup
		return nil, "", err
	}
	return p.clone(), prev, nil
}

// PurgeOwner deletes every project owned by owner (manifests, snapshots, sessions) and
// removes owner from the member lists of all other projects. It returns the deleted
// projects, so the caller can delete their workspace records, and the number of
// memberships removed.
//
// SECURITY: used when an operator deletes a key's data. A project file that cannot be
// removed stops the purge with an error, and the project stays listed, so nothing is
// reported as deleted that still exists (fail safe).
func (s *ProjectStore) PurgeOwner(owner string) ([]*Project, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var deleted []*Project
	for id, p := range s.projects {
		if p.OwnerKeyID != owner {
			continue
		}
		if err := os.Remove(filepath.Join(s.dir, id+".json")); err != nil && !os.IsNotExist(err) {
			return deleted, 0, err
		}
		_ = os.RemoveAll(filepath.Join(s.dir, id+".snapshots"))
		_ = os.RemoveAll(filepath.Join(s.dir, id+".sessions"))
		delete(s.projects, id)
		for _, ss := range p.Sessions {
			delete(s.sessions, ss.ID)
		}
		deleted = append(deleted, p)
	}
	removed := 0
	for _, p := range s.projects {
		role, isMember := p.Members[owner]
		if !isMember {
			continue
		}
		delete(p.Members, owner)
		updated := p.UpdatedAt
		p.UpdatedAt = time.Now().Unix()
		if err := s.saveLocked(p); err != nil {
			// Keep memory equal to disk; the purge reports the error and can be repeated.
			p.Members[owner], p.UpdatedAt = role, updated
			return deleted, removed, err
		}
		removed++
	}
	return deleted, removed, nil
}

// snapshotPath returns the manifest file of a snapshot (ids validated by callers).
func (s *ProjectStore) snapshotPath(projectID, snapshotID string) string {
	return filepath.Join(s.dir, projectID+".snapshots", snapshotID+".json")
}

// writeSnapshot stores a snapshot manifest (owner-only).
func (s *ProjectStore) writeSnapshot(projectID, snapshotID string, files map[string]*WorkspaceEntry) error {
	if err := os.MkdirAll(filepath.Join(s.dir, projectID+".snapshots"), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(files)
	if err != nil {
		return err
	}
	return writeFileAtomic(s.snapshotPath(projectID, snapshotID), data)
}

// readSnapshot loads a snapshot manifest.
func (s *ProjectStore) readSnapshot(projectID, snapshotID string) (map[string]*WorkspaceEntry, error) {
	if !projectIDRe.MatchString(projectID) || !projectIDRe.MatchString(snapshotID) {
		return nil, errProjectNotFound
	}
	data, err := os.ReadFile(s.snapshotPath(projectID, snapshotID))
	if err != nil {
		return nil, errProjectNotFound
	}
	var files map[string]*WorkspaceEntry
	if err := json.Unmarshal(data, &files); err != nil {
		return nil, fmt.Errorf("invalid snapshot file: %w", err)
	}
	return files, nil
}

// validWorkspacePath checks a workspace path against the allow-list grammar.
//
// SECURITY: relative only; segments of letters, digits, space and - _ . ( ) + @ , = ~;
// no "." or ".." segments, no empty segments, no leading or trailing spaces or trailing
// dots (Windows strips them), no Windows device names (judged as Windows does, see
// isWindowsDeviceName), no letters with a second canonical spelling
// (normalizationAmbiguous); bounded length and depth (CWE-22, CWE-41, CWE-67, CWE-73,
// CWE-176).
func validWorkspacePath(p string) bool {
	if p == "" || len(p) > maxWorkspacePathBytes || !utf8.ValidString(p) || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return false
	}
	segs := strings.Split(p, "/")
	if len(segs) > maxWorkspacePathDepth {
		return false
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." || len(seg) > 255 {
			return false
		}
		if strings.TrimSpace(seg) != seg || strings.HasSuffix(seg, ".") {
			return false
		}
		for _, r := range seg {
			// SECURITY: allow-list of characters; combining marks, format and control
			// characters, separators other than "/" and shell or Windows metacharacters
			// are all outside it.
			if !((unicode.IsLetter(r) && !normalizationAmbiguous(r)) || unicode.IsDigit(r) || strings.ContainsRune(" -_.()+@,=~", r)) {
				return false
			}
		}
		if isWindowsDeviceName(seg) {
			return false
		}
	}
	return true
}

// checkManifestPaths verifies a manifest stays materializable: paths unique under
// portableFoldKey (as case-insensitive file systems compare them), and no path is both a
// file and a directory of another file.
//
// SECURITY: without this a node or an unzip on Windows or macOS could write two manifest
// entries to one file, or fail half way through materializing a workspace (CWE-178).
func checkManifestPaths(files map[string]*WorkspaceEntry) error {
	folded := make(map[string]string, len(files))
	for p := range files {
		k := portableFoldKey(p)
		if other, dup := folded[k]; dup && other != p {
			a, b := other, p
			if b < a {
				a, b = b, a
			}
			return fmt.Errorf("%w: %q and %q differ only in case", errProjectInvalid, a, b)
		}
		folded[k] = p
	}
	for p := range files {
		segs := strings.Split(portableFoldKey(p), "/")
		for i := 1; i < len(segs); i++ {
			if parent, isFile := folded[strings.Join(segs[:i], "/")]; isFile {
				return fmt.Errorf("%w: %q is a file, so %q cannot be inside it", errProjectInvalid, parent, p)
			}
		}
	}
	return nil
}

// projectFileLimit is the most files one project may hold: maxProjectFiles, or the context pool
// size preset's MaxProjectFiles when the pool is on (GATEWAY_CONTEXT_POOL_SIZE=large raises it to
// 50,000 for 100 to 500 MB codebases on unified-memory machines; contextpool/sizes.go).
//
// SECURITY: the limit is always finite and comes from a reviewed preset, never from a request
// (CWE-770, NIST SC-5).
func (g *Gateway) projectFileLimit() int {
	if g.pool != nil {
		if n := g.pool.st.Sizes().MaxProjectFiles; n > 0 {
			return n
		}
	}
	return maxProjectFiles
}
