// node_workspace.go copies a project's workspace onto an attached Go node (MASTER-TODO
// section 4, slice D1; guide docs/features/node-workspace-sync.md; design record
// docs/features/files-workspaces-agents-mcp-design.md).
//
//	POST /v1/projects/{id}/workspace/sync   start (or confirm) a copy of the current version  (editor)
//	                                        optional body {"os": "windows"}: on a Windows runner
//	GET  /v1/projects/{id}/workspace/sync   state of the last copy (and of the last delta)    (viewer)
//	                                        ?os=windows: the Windows copy (ADR-035 U1b)
//	GET  /v1/projects/{id}/copies           every copy of the project, one per kind               (viewer)
//	GET  /v1/node/files/{file_id}           node listener: content of one granted file        (attached node)
//
// Bringing a copy's changes back is node_workspace_delta.go (slice D2b).
//
// How it works: the gateway sends the node a signed workspace_materialize command that lists
// every file as {path, sha256, bytes, file_id} plus a random fetch grant. The node downloads
// each file it does not already hold from the node listener with its session token and the
// grant, checks size and SHA-256 against the signed list, builds the tree in a fresh folder
// and swaps it in. It answers with a digest of the manifest it built, which the gateway
// compares with its own.
//
// Inputs / trust boundaries: project routes carry a user API key (role checked under the
// project store lock); the fetch route is called by an attached node (session token) and is
// untrusted input; node results are untrusted and are checked against what was sent.
//
// SECURITY controls:
//   - Off by default (GATEWAY_WORKSPACE_SYNC): workspace files leave the gateway for a
//     contributor's machine, so an operator must opt in (CISA Secure by Design defaults).
//   - Role checks: editors start a copy, viewers read its state (OWASP API1/API5, NIST AC-3).
//   - Least privilege for nodes: a grant names one peer, one project's records and the exact
//     file ids of one command, and expires; any other id answers 403 (CWE-639, NIST AC-6).
//     Only a hash of the grant is kept. Fetches per grant are capped (CWE-770).
//   - Integrity: digests and sizes travel in the Ed25519-signed command; the node verifies
//     every byte and the gateway verifies the node's manifest digest (NIST SI-7).
//   - Only approved, online peers that advertise the feature and whose limits fit are chosen;
//     one copy per project and a global cap on concurrent copies (CWE-770).
//   - Trust levels (trust.go): a copy goes only to a node at or above the min_trust of the key
//     that starts it; otherwise 503 no_eligible_node, never a lower-level node (NIST AC-4).
//   - Operating system (Windows VM release, parts 3b and 3c): a copy goes to a node whose runner is
//     Windows only when the caller asks for {"os": "windows"}, and then only to a runner whose
//     probe confirmed Windows; a copy asked for without it never goes there. The body is an
//     allow-list: no other field, no other value (CWE-20, NIST AC-4, CM-7).
//   - One copy per kind (ADR-035 U1b): a project may hold a default copy (a node whose runner is
//     not Windows) and a Windows copy at the same time. Each kind has its own slot, its own
//     delta and its own tool lock, keyed by copyKey; the routing rules above still decide which
//     node may hold which kind, so the kinds never share a node folder (CWE-362, NIST AC-4).
//   - Node error text is never shown to users; only codes from a fixed list are (CWE-209).
//   - Starts, results and grant refusals are logged with ids and counts only (NIST AU-2,
//     AU-3, CWE-532).
//
// Dependencies: Go standard library only.
package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/flow"
)

const (
	// workspaceSyncFeature is the capability a node advertises under "workspace.features".
	workspaceSyncFeature = "sync_v1"
	// syncTimeout bounds one copy end to end, and with it the grant's lifetime.
	syncTimeout = 15 * time.Minute
	// maxSyncFiles and maxConcurrentSyncs bound one command and the gateway's goroutines.
	maxSyncFiles       = 10000
	maxConcurrentSyncs = 16
	// minFetchRate is the slowest download the fetch route waits for (bytes per second).
	minFetchRate = 64 << 10
)

// syncPollInterval is how often a running copy checks that its node is still online (a
// variable so tests can shorten it).
var syncPollInterval = 5 * time.Second

var (
	nodeFileRe   = regexp.MustCompile(`^/v1/node/files/([0-9a-f]{32})$`)
	grantTokenRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// syncErrorCodes are the node error codes shown to users; anything else is "node_error".
	syncErrorCodes = map[string]bool{"invalid_argument": true, "resource_exhausted": true, "permission_denied": true,
		"data_loss": true, "unavailable": true, "aborted": true, "internal": true, "not_found": true,
		"failed_precondition": true}
)

// syncRef is one file of a materialize command.
type syncRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	FileID string `json:"file_id"`
}

// fetchGrant lets one peer read the listed records of one project until it expires.
type fetchGrant struct {
	peerID  string
	owner   string             // record owner, "project:<id>"
	files   map[string]syncRef // file id -> ref
	expires time.Time
	fetches int
}

// projectSync is the state of a project's last copy to a node.
type projectSync struct {
	PeerID      string
	WorkspaceID string
	Version     int64
	Manifest    string // manifest digest the node must report
	State       string // pending | ready | failed
	Error       string
	Files       int
	Bytes       int64
	Fetched     int
	Reused      int
	StartedAt   int64
	FinishedAt  int64
	// OS is the system the copy was asked for: "" (any node whose runner is not Windows, or no
	// runner) or "windows" (a node whose runner the probe confirmed as Windows). A delta's refresh
	// keeps it.
	OS string
	// session is the hash of the node session the copy was sent on (never shown). A node that
	// authenticates again may have restarted with an empty workspace folder (a tmpfs, say),
	// so a copy counts as present only while that session lasts.
	session string
	// DraftID is the draft line the copy was made from ("" = main); Version is then the draft's
	// version. A delta of such a copy commits into that draft, never into main (ADR-035 U4a).
	DraftID string
	// Backend is the Windows sandbox backend of the runner that holds the copy (sandbox.backend:
	// vm, appcontainer, codex-elevated; "" for other copies).
	Backend string
	// key is the copy's slot in workspaceSyncState (copyKey of the project id and OS).
	key string
	// base is the manifest that was sent, by path (never changed after the copy starts). A
	// delta is checked against it and merged with it (node_workspace_delta.go).
	base map[string]syncRef
}

// workspaceSyncState holds grants and per-project copy state. Lock order: mu may be held
// while taking nodeAttach.mu, never the other way round.
type workspaceSyncState struct {
	mu       sync.Mutex
	grants   map[string]*fetchGrant  // sha256(grant token) -> grant
	projects map[string]*projectSync // project id -> last copy
	uploads  map[string]*uploadGrant // sha256(upload grant token) -> grant (node_workspace_delta.go)
	deltas   map[string]*deltaSync   // project id -> last delta
	pending  int                     // copies and deltas running
	// tools marks projects with a tool call running and toolCalls counts those calls
	// (node_workspace_tools.go).
	tools     map[string]bool
	toolCalls int
}

// initLocked creates the maps on first use. Caller holds mu.
func (s *workspaceSyncState) initLocked() {
	if s.projects == nil {
		s.projects, s.deltas = map[string]*projectSync{}, map[string]*deltaSync{}
	}
	if s.grants == nil {
		s.grants = map[string]*fetchGrant{}
	}
	if s.uploads == nil {
		s.uploads = map[string]*uploadGrant{}
	}
	if s.tools == nil {
		s.tools = map[string]bool{}
	}
}

// deltaRunningLocked reports whether a delta of project pid is running. Caller holds mu.
func (s *workspaceSyncState) deltaRunningLocked(pid string) bool {
	d := s.deltas[pid]
	return d != nil && d.State == "pending"
}

// grantFiles lets one attached peer download the listed records of owner (a key id, or
// "project:<id>" for workspace records) through GET /v1/node/files/{file_id} until ttl has
// passed or the grant is revoked. It returns the token to put in a signed command and the
// hash to revoke it with. Workspace sync uses it; so can any other signed command that
// carries file references {path, sha256, bytes, file_id} (for example job inputs).
//
// SECURITY: the token is 256 random bits and only its hash is stored; the grant names one
// peer and exact file ids with their digests and sizes; fetches are capped (CWE-639,
// CWE-613, CWE-770). The caller must revoke it when the command ends.
func (a *nodeAttach) grantFiles(peerID, owner string, refs []syncRef, ttl time.Duration) (token, hash string) {
	a.wsync.mu.Lock()
	defer a.wsync.mu.Unlock()
	return a.grantFilesLocked(peerID, owner, refs, ttl)
}

// grantFilesLocked is grantFiles for a caller that holds a.wsync.mu.
func (a *nodeAttach) grantFilesLocked(peerID, owner string, refs []syncRef, ttl time.Duration) (token, hash string) {
	a.wsync.initLocked()
	files := make(map[string]syncRef, len(refs))
	for _, ref := range refs {
		files[ref.FileID] = ref
	}
	token = randHex(32)
	hash = sha256Hex([]byte(token))
	a.wsync.grants[hash] = &fetchGrant{peerID: peerID, owner: owner, files: files, expires: time.Now().Add(ttl)}
	return token, hash
}

// revokeGrant ends a grant made by grantFiles; unknown hashes are ignored.
func (a *nodeAttach) revokeGrant(hash string) {
	a.wsync.mu.Lock()
	defer a.wsync.mu.Unlock()
	delete(a.wsync.grants, hash)
}

// nodeWorkspaceID is the workspace id a project gets on every node (stable, so a node can
// reuse unchanged files on the next copy).
func nodeWorkspaceID(projectID string) string { return "prj-" + projectID }

// manifestDigest is the digest both sides compute over a sorted file list: for each file,
// path, sha256 and decimal size, each followed by a newline. Paths never contain newlines
// (validWorkspacePath refuses control characters).
func manifestDigest(refs []syncRef) string {
	h := sha256.New()
	for _, r := range refs {
		io.WriteString(h, r.Path+"\n"+r.SHA256+"\n"+strconv.FormatInt(r.Bytes, 10)+"\n")
	}
	return hex.EncodeToString(h.Sum(nil))
}

// syncView is the JSON form of a copy's state.
func syncView(pid string, s *projectSync) Map {
	if s == nil {
		return Map{"object": "workspace.sync", "project_id": pid, "state": "none"}
	}
	m := Map{"object": "workspace.sync", "project_id": pid, "state": s.State, "peer_id": s.PeerID,
		"workspace_id": s.WorkspaceID, "version": s.Version, "file_count": s.Files, "bytes": s.Bytes,
		"started_at": s.StartedAt}
	if s.State != "pending" {
		m["finished_at"] = s.FinishedAt
		m["files_fetched"], m["files_reused"] = s.Fetched, s.Reused
	}
	if s.Error != "" {
		m["error"] = s.Error
	}
	if s.OS != "" {
		m["os"] = s.OS
	}
	if s.DraftID != "" {
		m["draft_id"] = s.DraftID
	}
	if s.Backend != "" {
		m["backend"] = s.Backend
	}
	return m
}

// syncOSWindows and syncOSUniversal are the values the "os" field of POST .../workspace/sync
// takes: the Windows copy, and the universal sandbox copy (ADR-035 U2) on a runner that reports
// sandbox.copy_kind "universal".
const (
	syncOSWindows   = "windows"
	syncOSUniversal = "universal"
)

// nodeCopyOS lists the OS values a node copy may have: "" is the default copy (a node whose
// runner is not Windows), syncOSWindows the Windows copy. Order is the order of GET .../copies.
var nodeCopyOS = []string{"", syncOSWindows, syncOSUniversal}

// copyKey is the slot of project pid's copy for osName in workspaceSyncState: the project id for
// the default copy (unchanged from one copy per project), "<id>/windows" for the Windows copy.
func copyKey(pid, osName string) string {
	if osName == "" {
		return pid
	}
	return pid + "/" + osName
}

// resolveLocked picks the copy a request means. With osWant set, that kind's slot. Without it,
// the default copy when one exists, else the Windows copy when one exists (so a project that
// only has a Windows copy behaves as it did with one copy per project), else the default slot.
// Caller holds mu.
func (s *workspaceSyncState) resolveLocked(pid, osWant string) string {
	if osWant == copyOSLinux {
		// An OS-named linux. tool call: the default copy only, never the Windows one (tool_names.go).
		return pid
	}
	if osWant != "" {
		return copyKey(pid, osWant)
	}
	if s.projects[pid] != nil {
		return pid
	}
	if s.projects[copyKey(pid, syncOSWindows)] != nil {
		return copyKey(pid, syncOSWindows)
	}
	return pid
}

// readCopyOS reads the optional ?os= of a GET that names one copy: "" or "windows".
//
// Security: allow-list; anything else is 400 (CWE-20).
func readCopyOS(r *http.Request) (string, *apiErr) {
	switch v := r.URL.Query().Get("os"); v {
	case "", syncOSWindows, syncOSUniversal:
		return v, nil
	}
	return "", newErr(400, `"os" must be "windows", "universal" or left out`, "invalid_request")
}

// maxSyncOptionsBytes bounds the optional body of POST .../workspace/sync ({"os": "windows"}).
const maxSyncOptionsBytes = 1024

// syncOptions is the optional body of a copy or collection request.
type syncOptions struct {
	OS      string // "" or "windows"
	DraftID string // "" (main) or a draft line's id (ADR-035 U4a)
}

// reDraftID is the grammar of a draft id (drafts.go makes 32 lower-case hex).
var reDraftID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// readSyncOptions reads the optional body of POST /v1/projects/{id}/workspace/sync (and of
// .../sync/delta): {"os": "windows"} names the Windows copy, {"draft_id": "<32 hex>"} makes the
// copy from a draft line instead of main (ADR-035 U4a).
//
// Security: an allow-list (two fields, fixed grammars); anything else is 400 before any node is
// chosen; the body is bounded while it is read (CWE-20, CWE-770). Whether the draft exists and
// the caller may use it is checked later, under the project's role rules.
func readSyncOptions(w http.ResponseWriter, r *http.Request) (syncOptions, *apiErr) {
	var o syncOptions
	if r.Body == nil {
		return o, nil
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSyncOptionsBytes))
	if err != nil {
		return o, newErr(413, "the body of a copy request is at most 1 KiB", "too_large")
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return o, nil
	}
	var m Map
	if json.Unmarshal(b, &m) != nil || m == nil {
		return o, newErr(400, "invalid JSON object body", "invalid_request")
	}
	for k := range m {
		if k != "os" && k != "draft_id" {
			return o, newErr(400, `unknown field in a copy request; only "os" and "draft_id" are allowed`, "invalid_request")
		}
	}
	switch m["os"] {
	case nil:
	case syncOSWindows, syncOSUniversal:
		o.OS = m["os"].(string)
	default:
		return o, newErr(400, `"os" must be "windows" or "universal"; leave it out for the default (Linux) copy`, "invalid_request")
	}
	if v, has := m["draft_id"]; has && v != nil {
		d, isStr := v.(string)
		if !isStr || !reDraftID.MatchString(d) {
			return o, newErr(400, `"draft_id" must be a draft id`, "invalid_request")
		}
		o.DraftID = d
	}
	return o, nil
}

// workspaceLimits reads the limits a peer advertises; ok is false when it cannot sync.
// Caller holds a.mu. The values are node claims, clamped to sane ranges.
func workspaceLimits(p *attachedPeer) (maxFiles int, maxBytes, maxFile int64, ok bool) {
	ws, _ := p.caps["workspace"].(Map)
	ok = hasWorkspaceFeature(p, workspaceSyncFeature)
	maxFiles = int(clampNum(ws["max_files"], maxSyncFiles))
	maxBytes = int64(clampNum(ws["max_bytes"], 1<<40))
	maxFile = int64(clampNum(ws["max_file_bytes"], 1<<40))
	return maxFiles, maxBytes, maxFile, ok && maxFiles > 0 && maxBytes > 0 && maxFile > 0
}

// hasWorkspaceFeature reports whether a peer advertises feature under
// capabilities.workspace.features. Caller holds a.mu.
func hasWorkspaceFeature(p *attachedPeer, feature string) bool {
	ws, _ := p.caps["workspace"].(Map)
	feats, _ := ws["features"].([]any)
	for _, f := range feats {
		if f == feature {
			return true
		}
	}
	return false
}

// offlineAfter is how long a silent node still counts as online.
func (a *nodeAttach) offlineAfter() time.Duration {
	return time.Duration(a.g.Cfg.HeartbeatTimeoutSec * float64(time.Second))
}

// handleWorkspaceSync serves POST and GET /v1/projects/{id}/workspace/sync.
func (g *Gateway) handleWorkspaceSync(w http.ResponseWriter, r *http.Request, k *APIKey, id string) *apiErr {
	if g.attach == nil || !g.Cfg.WorkspaceSync {
		return newErr(503, "workspace sync is not enabled on this gateway", "service_unavailable")
	}
	pr, role, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	a := g.attach
	if r.Method == http.MethodGet {
		osq, e := readCopyOS(r)
		if e != nil {
			return e
		}
		offline := a.offlineAfter()
		a.wsync.mu.Lock()
		defer a.wsync.mu.Unlock()
		a.wsync.initLocked()
		key := a.wsync.resolveLocked(id, osq)
		var cp *projectSync
		if s := a.wsync.projects[key]; s != nil {
			c := *s
			cp = &c
			// A ready copy on a node that left or restarted may be gone: say so rather than
			// report it as present.
			if why := a.peerState(c.PeerID, c.session, offline); c.State == "ready" && why != "" {
				cp.State, cp.Error = "stale", why
			}
		}
		view := syncView(id, cp)
		if d := a.wsync.deltas[key]; d != nil {
			view["delta"] = deltaView(id, d)
		}
		return ok(w, view)
	}
	// SECURITY: starting a copy sends the files to a node, so it needs edit rights (AC-3).
	if !roleAtLeast(role, roleEditor) {
		return projectErr(errForbiddenRole)
	}
	opt, e := readSyncOptions(w, r)
	if e != nil {
		return e
	}
	view, status, e := a.startSync(pr, k.ID, opt.OS, opt.DraftID)
	if e != nil {
		return e
	}
	send(w, status, view, nil)
	return nil
}

// listCopies serves GET /v1/projects/{id}/copies: the project's node copies, one per kind, with
// their state, version and whether they are behind the main version (viewer).
//
// SECURITY: the same role check as GET .../workspace/sync (NIST AC-3); only ids, counts and fixed
// state words are shown, never node error text (CWE-209).
func (g *Gateway) listCopies(w http.ResponseWriter, k *APIKey, id string) *apiErr {
	if g.attach == nil || !g.Cfg.WorkspaceSync {
		return newErr(503, "workspace sync is not enabled on this gateway", "service_unavailable")
	}
	pr, _, err := g.projects.Get(k.ID, id)
	if err != nil {
		return projectErr(err)
	}
	a := g.attach
	offline := a.offlineAfter()
	a.wsync.mu.Lock()
	defer a.wsync.mu.Unlock()
	a.wsync.initLocked()
	data := make([]any, 0, len(nodeCopyOS))
	for _, osName := range nodeCopyOS {
		key := copyKey(id, osName)
		s := a.wsync.projects[key]
		if s == nil {
			continue
		}
		c := *s
		if why := a.peerState(c.PeerID, c.session, offline); c.State == "ready" && why != "" {
			c.State, c.Error = "stale", why
		}
		view := syncView(id, &c)
		kind := "default"
		if osName != "" {
			kind = osName
		}
		view["object"], view["kind"] = "project.copy", kind
		if c.DraftID == "" {
			view["behind_main"] = c.Version != pr.Version
		} else if i := pr.draftIndex(c.DraftID); i >= 0 {
			// A draft copy is compared with its draft, not main (ADR-035 U4a).
			view["behind_draft"] = c.Version != pr.Drafts[i].Version
		} else {
			// The draft was promoted or deleted: the copy no longer has a line to commit into.
			view["draft_gone"] = true
		}
		if fam := a.peerRunnerFamily(c.PeerID); fam != "" {
			view["runner_os"] = fam
		}
		if d := a.wsync.deltas[key]; d != nil {
			view["delta"] = deltaView(id, d)
		}
		data = append(data, view)
	}
	return ok(w, Map{"object": "list", "project_id": id, "main_version": pr.Version, "data": data})
}

// peerRunnerFamily is the OS family a peer's runner reports ("" when none). Takes a.mu (lock
// order: wsync.mu, then a.mu).
func (a *nodeAttach) peerRunnerFamily(peerID string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return runnerFamily(a.peers[peerID])
}

// startSync starts a copy of pr's current version on a node, or confirms the copy already
// there. It returns the copy's view with 202 (started) or 200 (already there). The caller
// has checked that keyID may edit pr. osWant is "" (a node whose runner is not Windows) or
// "windows" (a node whose runner the probe confirmed as Windows; readSyncOptions). A delta that
// has just been committed calls it too, with the copy's own osWant, so the node's copy moves to
// the new version (node_workspace_delta.go).
func (a *nodeAttach) startSync(pr *Project, keyID, osWant, draftID string) (Map, int, *apiErr) {
	id := pr.ID
	// The files and version to copy: main, or a draft line (ADR-035 U4a). The draft's manifest is
	// re-validated on load (drafts.go loadDraft), so a damaged file cannot reach a node (CWE-22).
	srcFiles, srcVersion := pr.Files, pr.Version
	if draftID != "" {
		i := pr.draftIndex(draftID)
		if i < 0 {
			return nil, 0, newErr(404, "draft not found", "not_found")
		}
		files, err := a.g.loadDraft(pr, draftID)
		if err != nil {
			return nil, 0, draftErr(err)
		}
		srcFiles, srcVersion = files, pr.Drafts[i].Version
	}
	offline := a.offlineAfter()
	// SECURITY: a project's files are user data like a prompt, so they go only to a node at or
	// above the min_trust of the key that starts the copy (trust.go, NIST AC-4). A key that no
	// longer exists gets private, the strictest level (KeyStore.TrustOf). Looked up before any
	// lock is taken (in shared mode the key store asks Redis).
	need := a.g.Keys.TrustOf(a.g.Keys.lookup(keyID))
	// The Windows sandbox backends this project's Windows copy may use, in preference order: the
	// gateway's ceiling, narrowed by the owner and by the flow file of main (flow_api.go). Read
	// before any lock (it reads project files).
	// SECURITY: a flow file that cannot be read or asks for more than is allowed stops the copy
	// (fail closed); no allowed backend online is no_capacity, never a weaker backend (NIST AC-6).
	var winAllowed []string
	if osWant == syncOSUniversal && !containsStr(a.g.flowPolicy(pr).CopyKinds, syncOSUniversal) {
		// SECURITY: the gateway's GATEWAY_FLOW_COPY_KINDS and the owner's copy_kinds decide whether
		// a project may use the universal sandbox (narrow only, NIST AC-6).
		return nil, 0, newErr(403, "the universal sandbox is not allowed for this project", "copy_kind_not_allowed")
	}
	if osWant == syncOSWindows {
		var err error
		if winAllowed, err = a.g.windowsBackendsFor(pr); err != nil {
			return nil, 0, flowAPIErr(err)
		}
	}
	// The Linux sandbox backends the default (Linux) copy may use, in preference order: container,
	// linux-native or both (ADR-057, linux.backends). Same fail-closed rules as Windows.
	var linAllowed []string
	if osWant == "" {
		var err error
		if linAllowed, err = a.g.linuxBackendsFor(pr); err != nil {
			return nil, 0, flowAPIErr(err)
		}
	}
	refs := make([]syncRef, 0, len(srcFiles))
	var total int64
	for p, e := range srcFiles {
		refs = append(refs, syncRef{Path: p, SHA256: e.SHA256, Bytes: e.Size, FileID: e.FileID})
		total += e.Size
	}
	if len(refs) > maxSyncFiles {
		return nil, 0, newErr(413, "too many files to copy to a node", "too_large")
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].Path < refs[j].Path })
	digest := manifestDigest(refs)
	wsID := nodeWorkspaceID(id)
	// One slot per kind (ADR-035 U1b). The node folder name stays prj-<id>: the routing below
	// never puts two kinds on one node (Windows copies only on Windows runners, others never).
	key := copyKey(id, osWant)
	// NR-6 (tools_pairing.go): prefer, among allowed idle peers, the one in or paired with the project's home shard.
	pair := a.g.toolsPairingFor(id)

	// Reserve the project's slot (one copy per project, a bounded number per gateway), pick
	// a node and queue the command, all under wsync.mu: a keep-list sent to a node at the same
	// moment (sendKeepList) then always lists this copy. Lock order: wsync.mu, then a.mu.
	a.wsync.mu.Lock()
	a.wsync.initLocked()
	prev := a.wsync.projects[key]
	switch {
	case prev != nil && prev.State == "pending":
		a.wsync.mu.Unlock()
		return nil, 0, newErr(409, "a copy of this project is already running", "sync_in_progress")
	case a.wsync.deltaRunningLocked(key):
		// SECURITY: a new copy would replace the folder the node is reading changes from.
		a.wsync.mu.Unlock()
		return nil, 0, newErr(409, "the copy's changes are being collected", "delta_in_progress")
	case prev != nil && prev.State == "ready" && prev.Manifest == digest && prev.Version == srcVersion && prev.DraftID == draftID &&
		a.peerState(prev.PeerID, prev.session, offline) == "" && a.approved(prev.PeerID) && a.peerMeets(prev.PeerID, need) &&
		prev.OS == osWant && a.peerRunsWindows(prev.PeerID) == (osWant == syncOSWindows) &&
		a.peerUniversal(prev.PeerID) == (osWant == syncOSUniversal) &&
		(osWant != syncOSWindows || containsStr(winAllowed, a.peerBackend(prev.PeerID))) &&
		(osWant != "" || containsStr(linAllowed, linuxBackendName(a.peerBackend(prev.PeerID)))):
		c := *prev
		a.wsync.mu.Unlock()
		return syncView(id, &c), 200, nil // already there: nothing to send
	case a.wsync.tools[key]:
		// SECURITY: a new copy would replace the folder a tool is working in (CWE-362).
		a.wsync.mu.Unlock()
		return nil, 0, newErr(409, "a tool call on this project is running; retry shortly", "tool_in_progress")
	case a.wsync.pending >= maxConcurrentSyncs:
		a.wsync.mu.Unlock()
		return nil, 0, newErr(503, "too many workspace copies are running; retry shortly", "busy")
	}

	// Pick a peer: the previous one when it still qualifies, else the least busy.
	a.mu.Lock()
	var best *attachedPeer
	lowerOnly := false                  // some peer could hold the copy, but only below the required level
	probing := false                    // a Windows copy: some Windows runner is still being probed
	backendOff := false                 // some runner of the right OS uses a backend the project does not allow
	rank := func(p *attachedPeer) int { // position of p's backend in the preference order
		if osWant == "" {
			for i, b := range linAllowed {
				if linuxBackendName(peerSandboxBackend(p)) == b {
					return i
				}
			}
			return len(linAllowed)
		}
		for i, b := range winAllowed {
			if p.sandbox != nil && p.sandbox.Backend == b {
				return i
			}
		}
		return len(winAllowed)
	}
	winReq := &Requirements{OS: syncOSWindows}
	now := a.now()
	for _, p := range a.peers {
		maxFiles, maxBytes, maxFile, can := workspaceLimits(p)
		if !can || p.node == nil || now.Sub(p.lastSeen) > offline || !a.approved(p.peerID) ||
			len(refs) > maxFiles || total > maxBytes || largestFile(refs) > maxFile {
			continue
		}
		// Most of a copy's sandbox tools (run_tests, git_*, os_info and the others) run POSIX
		// commands in the runner of the node that holds it, so a copy goes to a node whose runner
		// is Windows only when the caller asked for Windows, and a Windows copy only there (the
		// Windows VM release's second node; runs.go startRun applies the same rule to runs). On a
		// Windows copy only the tools that take the program from the caller are offered
		// (windowsSandboxTool).
		win := runnerFamily(p) == syncOSWindows
		if win != (osWant == syncOSWindows) {
			continue
		}
		// The universal sandbox copy (ADR-035 U2) goes only to a node whose runner is the
		// universal container (it also takes snapshots), and no other copy goes there, so the
		// two never share the node's prj-<id> folder.
		uni := p.sandbox != nil && p.sandbox.CopyKind == syncOSUniversal && runnerAccepted(&a.g.Cfg, p.sandbox)
		if uni != (osWant == syncOSUniversal) || (uni && !p.sandbox.Workspace) {
			continue
		}
		if win {
			// SECURITY: only a runner that takes snapshots and whose probe confirmed Windows (the
			// claim alone is the node's word) (CWE-345, NIST AC-4).
			if !p.sandbox.Workspace {
				continue
			}
			// SECURITY: only a backend the gateway, the owner and the flow file all allow
			// (codex-restricted never: runnerAccepted already hides such a runner) (NIST AC-6).
			if !containsStr(winAllowed, p.sandbox.Backend) {
				backendOff = true
				continue
			}
			if plat, wait := a.routingPlatform(p, winReq); !winReq.Meets(plat) {
				probing = probing || wait
				continue
			}
		}
		// SECURITY: a Linux copy goes only to a runner whose backend (container or linux-native) the
		// gateway, the owner and the flow file all allow (ADR-057, NIST AC-6).
		lin := osWant == ""
		if lin && !containsStr(linAllowed, linuxBackendName(peerSandboxBackend(p))) {
			backendOff = true
			continue
		}
		if !p.node.Trust().Meets(need) {
			lowerOnly = true
			continue
		}
		if prev != nil && p.peerID == prev.PeerID {
			best = p
			break
		}
		ranked := win || lin
		if best == nil || (ranked && rank(p) < rank(best)) ||
			((!ranked || rank(p) == rank(best)) && pair.pairBetter(p, best)) {
			best = p
		}
	}
	if best == nil {
		a.mu.Unlock()
		a.wsync.mu.Unlock()
		switch {
		case lowerOnly:
			// SECURITY: fail closed; never copy to a lower-level node (NIST SC-24, CWE-636).
			return nil, 0, errNoEligibleNode()
		case probing:
			e := newErr(503, "the Windows sandbox runners are still being probed; retry shortly", "no_capacity")
			e.retry = 5
			return nil, 0, e
		case osWant == syncOSUniversal:
			return nil, 0, newErr(503, "no attached node with a universal sandbox runner can hold this workspace", "no_capacity")
		case osWant == syncOSWindows && backendOff:
			return nil, 0, newErr(503, "no attached Windows sandbox runner uses a backend this project allows ("+strings.Join(winAllowed, ", ")+")", "no_capacity")
		case osWant == syncOSWindows:
			return nil, 0, newErr(503, "no attached node with a confirmed Windows sandbox runner can hold this workspace", "no_capacity")
		case osWant == "" && backendOff:
			return nil, 0, newErr(503, "no attached Linux sandbox runner uses a backend this project allows ("+strings.Join(linAllowed, ", ")+")", "no_capacity")
		}
		return nil, 0, newErr(503, "no attached node can hold this workspace", "no_capacity")
	}
	token, gh := a.grantFilesLocked(best.peerID, pr.recordOwner(), refs, syncTimeout)
	list := make([]any, len(refs))
	base := make(map[string]syncRef, len(refs))
	for i, ref := range refs {
		list[i] = Map{"path": ref.Path, "sha256": ref.SHA256, "bytes": ref.Bytes, "file_id": ref.FileID}
		base[ref.Path] = ref
	}
	body := Map{"workspace_id": wsID, "project_id": id, "version": srcVersion, "files": list,
		"total_bytes": total, "manifest_sha256": digest, "grant": token, "origin": "public"}
	peerID, sess := best.peerID, best.tokenHash
	backend := ""
	// The copy names the backend that confines it: a Windows backend, or linux-native for a Linux
	// copy on a built-in native runner (ADR-057); a container runner reports none.
	if best.sandbox != nil && (osWant == syncOSWindows || containsStr(flow.LinuxBackends, best.sandbox.Backend)) {
		backend = best.sandbox.Backend
	}
	cid, ch, queued := a.enqueueLocked(best, "workspace_materialize", body, true)
	if queued && prev != nil && prev.PeerID != "" && prev.PeerID != peerID {
		// SECURITY: the project moves to another node, so the node that held it deletes its
		// copy (data minimization, NIST SI-12). Best effort: an absent node is told by the
		// keep-list when it next attaches (node_workspace_prune.go).
		if old := a.peers[prev.PeerID]; old != nil {
			_, _, _ = a.enqueueLocked(old, "workspace_drop", Map{"workspace_id": prev.WorkspaceID, "origin": "public"}, false)
		}
	}
	a.mu.Unlock()
	if !queued {
		delete(a.wsync.grants, gh)
		a.wsync.mu.Unlock()
		return nil, 0, newErr(503, "the node is busy; retry shortly", "busy")
	}
	st := &projectSync{PeerID: peerID, session: sess, WorkspaceID: wsID, Version: srcVersion, DraftID: draftID, Manifest: digest,
		State: "pending", Files: len(refs), Bytes: total, StartedAt: time.Now().Unix(), base: base, OS: osWant, key: key,
		Backend: backend}
	a.wsync.projects[key] = st
	a.wsync.pending++
	c := *st
	a.wsync.mu.Unlock()
	log.Printf("workspace sync: key %s started copy of project %s version %d draft %q (%d file(s), %d byte(s)) on peer %s",
		keyID, id, srcVersion, draftID, len(refs), total, peerID)
	// Tracked like the upload workers (when uploads are on), so Close waits for the
	// bookkeeping this goroutine does; waitResult returns at once when the gateway stops.
	if u := a.g.uploads; u != nil {
		u.workers.Add(1)
		go func() {
			defer u.workers.Done()
			a.awaitSync(key, st, peerID, sess, cid, gh, ch, offline)
		}()
	} else {
		go a.awaitSync(key, st, peerID, sess, cid, gh, ch, offline)
	}
	return syncView(id, &c), 202, nil
}

// peerState reports whether a copy sent to peerID on session sess can still be counted as
// present: "" when that session is live, "node_offline" when the peer is gone or silent, and
// "node_restarted" when it has authenticated again since. Takes a.mu.
func (a *nodeAttach) peerState(peerID, sess string, offline time.Duration) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.peers[peerID]
	switch {
	case p == nil || a.now().Sub(p.lastSeen) > offline:
		return "node_offline"
	case p.tokenHash != sess:
		return "node_restarted"
	}
	return ""
}

// largestFile returns the size of the biggest file in refs.
func largestFile(refs []syncRef) int64 {
	var m int64
	for _, r := range refs {
		m = max(m, r.Bytes)
	}
	return m
}

// waitResult waits for the answer to command cid on ch. A node that goes silent or
// authenticates again (a restart loses the running work) ends the wait at the next poll
// instead of at the 15-minute deadline. It returns the answer, or nil and a reason code,
// and always removes the result channel.
func (a *nodeAttach) waitResult(ch chan Map, peerID, sess, cid string, offline time.Duration) (Map, string) {
	return a.waitResultUntil(context.Background(), ch, peerID, sess, cid, offline, syncTimeout)
}

// waitResultUntil is waitResult with a deadline d, which also ends with ctx (reason
// "client_gone").
func (a *nodeAttach) waitResultUntil(ctx context.Context, ch chan Map, peerID, sess, cid string, offline, d time.Duration) (Map, string) {
	var res Map
	reason := ""
	deadline := time.NewTimer(d)
	tick := time.NewTicker(a.syncPoll)
	defer deadline.Stop()
	defer tick.Stop()
wait:
	for {
		select {
		case res = <-ch:
			break wait
		case <-deadline.C:
			reason = "timeout"
			break wait
		case <-tick.C:
			if why := a.peerState(peerID, sess, offline); why != "" {
				reason = why
				break wait
			}
		case <-a.g.stop:
			reason = "gateway_stopping"
			break wait
		case <-ctx.Done():
			reason = "client_gone"
			break wait
		}
	}
	a.mu.Lock()
	if p := a.peers[peerID]; p != nil {
		delete(p.results, cid)
	}
	a.mu.Unlock()
	return res, reason
}

// awaitSync waits for the node's result, checks it and records the outcome. pid is the copy's
// slot (copyKey), which is also what the log lines name. It always
// removes the grant and the result channel.
func (a *nodeAttach) awaitSync(pid string, st *projectSync, peerID, sess, cid, grantHash string, ch chan Map, offline time.Duration) {
	res, reason := a.waitResult(ch, peerID, sess, cid, offline)
	if res != nil {
		reason = checkSyncResult(res, st)
	}
	a.wsync.mu.Lock()
	defer a.wsync.mu.Unlock()
	delete(a.wsync.grants, grantHash)
	a.wsync.pending--
	if a.wsync.projects[pid] != st {
		return // the project was deleted meanwhile; nothing to record
	}
	st.FinishedAt = time.Now().Unix()
	if reason == "" {
		st.State = "ready"
		st.Fetched, st.Reused = int(clampNum(res["fetched"], maxSyncFiles)), int(clampNum(res["reused"], maxSyncFiles))
		log.Printf("workspace sync: project %s version %d ready on peer %s (%d fetched, %d reused)", pid, st.Version, peerID, st.Fetched, st.Reused)
		return
	}
	st.State, st.Error = "failed", reason
	log.Printf("workspace sync: copy of project %s to peer %s failed: %s", pid, peerID, reason)
}

// checkSyncResult returns "" when the node built exactly the workspace that was sent, or a
// fixed reason code.
//
// SECURITY: the result is untrusted; success needs the node to report the same workspace,
// version, counts and manifest digest (NIST SI-7). Free text from the node is dropped.
func checkSyncResult(res Map, st *projectSync) string {
	if code := nodeFailure(res); code != "" {
		return code
	}
	ws, _ := res["workspace_id"].(string)
	ver, _ := res["version"].(float64)
	n, _ := res["files"].(float64)
	b, _ := res["bytes"].(float64)
	md, _ := res["manifest_sha256"].(string)
	if ws != st.WorkspaceID || int64(ver) != st.Version || int(n) != st.Files || int64(b) != st.Bytes || md != st.Manifest {
		return "manifest_mismatch"
	}
	return ""
}

// nodeFailure returns "" when a node result reports success, else its error code when the
// code is on the fixed list, else "node_error".
//
// SECURITY: free text from the node is never shown to users (CWE-209).
func nodeFailure(res Map) string {
	if okv, _ := res["ok"].(bool); okv {
		return ""
	}
	e, _ := res["error"].(Map)
	code, _ := e["code"].(string)
	if !syncErrorCodes[code] {
		code = "node_error"
	}
	return code
}

// forgetProjectSync drops a deleted project's copy state and asks the node that held the
// copy to delete it (best effort: the node may be offline).
//
// A node that is offline at that moment deletes the copy when it next attaches, because the
// keep-list it then receives no longer lists it (node_workspace_prune.go).
func (g *Gateway) forgetProjectSync(pid string) {
	a := g.attach
	if a == nil {
		return
	}
	// Every kind's copy goes (ADR-035 U1b: a project may hold one per kind).
	type drop struct{ peer, ws string }
	var drops []drop
	var orphans []string
	orphanOwner := ""
	a.wsync.mu.Lock()
	for _, osName := range nodeCopyOS {
		key := copyKey(pid, osName)
		st := a.wsync.projects[key]
		delete(a.wsync.projects, key)
		// SECURITY: a delta of the deleted project can upload nothing more, and the files it
		// already sent are deleted here (those stored before the project's records were deleted
		// went with them; later ones are refused by receiveFile) (CWE-459).
		if d := a.wsync.deltas[key]; d != nil {
			if gr := a.wsync.uploads[d.grantHash]; gr != nil {
				orphanOwner = gr.owner
				for id := range gr.files {
					orphans = append(orphans, id)
				}
			}
			delete(a.wsync.uploads, d.grantHash)
			delete(a.wsync.deltas, key)
		}
		if st != nil && st.PeerID != "" {
			drops = append(drops, drop{st.PeerID, st.WorkspaceID})
		}
	}
	a.wsync.mu.Unlock()
	for _, id := range orphans {
		_ = g.AttachmentStore.Delete(orphanOwner, id)
	}
	if len(drops) == 0 {
		return
	}
	a.mu.Lock()
	for _, d := range drops {
		if p := a.peers[d.peer]; p != nil {
			_, _, _ = a.enqueueLocked(p, "workspace_drop", Map{"workspace_id": d.ws, "origin": "public"}, false)
		}
	}
	a.mu.Unlock()
}

// fetchFile serves GET /v1/node/files/{file_id} on the node listener.
//
// SECURITY: the caller must hold a live node session, and the grant from the signed command
// must belong to that peer, be unexpired and list this exact file id (CWE-639, NIST AC-6).
// The content is checked against the granted size and digest before it is sent, so a record
// that changed since the command was signed is refused rather than sent.
func (a *nodeAttach) fetchFile(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	p, e := a.session(r, ip)
	if e != nil {
		return e
	}
	m := nodeFileRe.FindStringSubmatch(r.URL.Path)
	gh, okGrant := grantDigest(r) // the token's digest; a forwarded call carries only that (shared_node_sessions.go)
	if m == nil || !okGrant {
		return newErr(404, "not found", "not_found")
	}
	fid := m[1]
	a.wsync.mu.Lock()
	gr := a.wsync.grants[gh]
	var ref syncRef
	allowed := false
	if gr != nil && gr.peerID == p.peerID && time.Now().Before(gr.expires) && gr.fetches < 3*len(gr.files)+16 {
		ref, allowed = gr.files[fid]
		gr.fetches++
	}
	owner := ""
	if gr != nil {
		owner = gr.owner
	}
	a.wsync.mu.Unlock()
	if !allowed {
		log.Printf("workspace sync: refused file %s to peer %s (no matching grant)", fid, p.peerID)
		return newErr(403, "file not granted", "forbidden")
	}
	path, rec, err := a.g.AttachmentStore.ContentPath(owner, fid)
	if err != nil {
		return newErr(404, "file not available", "not_found")
	}
	if rec.SHA256 != ref.SHA256 || rec.Size != ref.Bytes {
		return newErr(409, "file changed", "conflict")
	}
	f, err := os.Open(path)
	if err != nil {
		return newErr(404, "file not available", "not_found")
	}
	defer f.Close()
	// Large files on slow links need longer than the listener's write timeout.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(60*time.Second + time.Duration(ref.Bytes/minFetchRate)*time.Second))
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Length", strconv.FormatInt(ref.Bytes, 10))
	h.Set("X-Content-SHA256", ref.SHA256)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(200)
	if _, err := io.CopyN(w, f, ref.Bytes); err != nil {
		// The node sees a short body and fails the copy; nothing else to do here.
		log.Printf("workspace sync: sending file %s to peer %s stopped early", fid, p.peerID)
	}
	return nil
}

// peerMeets reports whether peerID is routed as a node at or above need (trust.go). Takes a.mu,
// so callers may hold wsync.mu but not a.mu.
func (a *nodeAttach) peerMeets(peerID string, need Trust) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.peers[peerID]
	return p != nil && p.node != nil && p.node.Trust().Meets(need)
}

// copyOnWindows reports whether project pid has a ready copy on a node whose runner says Windows.
// Takes wsync.mu, then a.mu.
func (a *nodeAttach) copyOnWindows(pid string) bool {
	a.wsync.mu.Lock()
	defer a.wsync.mu.Unlock()
	a.wsync.initLocked()
	st := a.wsync.projects[a.wsync.resolveLocked(pid, "")]
	return st != nil && st.State == "ready" && a.peerRunsWindows(st.PeerID)
}

// peerRunsWindows reports whether peerID's sandbox runner says Windows. A copy placed on such a node before its runner
// answered (the Windows VM boots in about a minute) is not reused for a copy asked for without "os": the next copy
// start moves it to a Linux node, since most of a copy's sandbox tools run POSIX commands. Takes a.mu (lock order:
// wsync.mu, then a.mu).
// peerBackend is the Windows sandbox backend a peer's runner reports ("" when none). Takes a.mu.
func (a *nodeAttach) peerBackend(peerID string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if p := a.peers[peerID]; p != nil && p.sandbox != nil {
		return p.sandbox.Backend
	}
	return ""
}

// peerSandboxBackend is the backend a peer's runner reports ("" without a runner record). Caller
// holds a.mu.
func peerSandboxBackend(p *attachedPeer) string {
	if p == nil || p.sandbox == nil {
		return ""
	}
	return p.sandbox.Backend
}

// linuxBackendName maps a runner's reported backend to its linux.backends name: linux-native for
// the built-in native sandbox, codex-linux for the Codex sandbox (ADR-039 M11), container for every
// other Linux runner (the container runner or an
// older host runner that GATEWAY_ACCEPT_HOST_RUNNERS let in; ADR-057).
func linuxBackendName(reported string) string {
	if reported == flow.BackendLinuxNative || reported == flow.BackendCodexLinux {
		return reported
	}
	return flow.BackendContainer
}

// peerUniversal reports whether a peer's runner is the universal sandbox container. Takes a.mu.
func (a *nodeAttach) peerUniversal(peerID string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.peers[peerID]
	return p != nil && p.sandbox != nil && p.sandbox.CopyKind == syncOSUniversal
}

func (a *nodeAttach) peerRunsWindows(peerID string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return runnerFamily(a.peers[peerID]) == "windows"
}
