// manager.go implements resumable upload sessions: create, put part, inspect, complete,
// abort and expiry cleanup (docs/GO_FILE_AGENT_HERMES_API.md section 4).
//
// Data flow: the gateway authenticates the caller and passes its owner id. Create reserves
// quota and fixes the part layout. Each PutPart streams one bounded chunk to an owner-only
// file named only by server-chosen numbers, hashing it on the fly. Complete concatenates
// the parts, verifies total size and SHA-256, checks the type policy and hands the
// assembled file to a Finalizer (the gateway's attachment store), which takes ownership.
//
// Trust boundaries: every argument except the owner id comes from the client and is
// validated here. The owner id is trusted (it comes from API-key authentication).
//
// SECURITY controls:
//   - Session ids are 128-bit crypto/rand hex and the only path component taken from a
//     request; part files are named from integers. Client filenames are metadata only
//     (CWE-22, NIST AC-3).
//   - Object-level authorization on every call: another owner's session is reported as
//     not found, indistinguishable from a missing one (BOLA/IDOR, CWE-639, OWASP API1).
//   - Fixed part size chosen by the server, a part-count cap, a per-file cap, per-owner
//     and global byte quotas, a per-owner open-session cap and a session TTL bound disk
//     use and abandoned data (CWE-400, CWE-770, NIST SC-5).
//   - Bodies are streamed with a hard byte limit; nothing is buffered whole in RAM.
//   - Per-part SHA-256 (required) and whole-file SHA-256 (required) detect truncation and
//     corruption; a retried part with the same digest is idempotent, a different digest is
//     a conflict and never overwrites (integrity, NIST SI-7).
//   - Files and directories are created 0600/0700; the index is written atomically.
//   - Shared mode (UseShared, PRC-A-02 / PRC-B-09, 2026-12-12): several gateway replicas share one
//     root on a shared volume. Every index change runs under a deployment-wide lock and is
//     followed by a version bump, so replicas never overwrite each other's index (CWE-362) and
//     reload it when it moved. Part writes and completions in progress are recorded in the
//     index as leases (Writers, CompletingUntil) so another replica treats the session as busy
//     (CWE-367); a replica that dies mid-write leaves leases that expire on their own.
//
// Dependencies: Go standard library and internal/sharedindex (stdlib only).
package uploads

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/replacefile"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/sharedindex"
)

// Errors returned by the manager. The gateway maps each one to a fixed HTTP status and a
// fixed message, so no internal detail (paths, OS errors) reaches the client.
var (
	ErrNotFound   = errors.New("upload session not found")
	ErrInvalid    = errors.New("invalid upload request")
	ErrTooLarge   = errors.New("upload too large")
	ErrQuota      = errors.New("upload quota exceeded")
	ErrConflict   = errors.New("upload conflict")
	ErrIncomplete = errors.New("upload incomplete")
	ErrChecksum   = errors.New("upload checksum mismatch")
	ErrType       = errors.New("file type not allowed")
	ErrBusy       = errors.New("upload session busy")
)

// State is an upload session's lifecycle state.
type State string

const (
	StateOpen       State = "open"       // accepting parts
	StateCompleting State = "completing" // being assembled and verified; no writes
	StateCompleted  State = "completed"  // finalized; FileID is set; kept until expiry for idempotent completion
	StateFailed     State = "failed"     // verification failed; parts discarded; kept until expiry so the client sees why
)

// Limits bounds every session. Zero values are replaced by the defaults in Normalize.
type Limits struct {
	MaxFileBytes      int64         // largest file one session may declare
	PartBytes         int64         // fixed size of every part except the last
	MaxParts          int           // upper bound on parts per session
	SessionTTL        time.Duration // time from creation until an unfinished session is reclaimed
	OwnerQuotaBytes   int64         // stored bytes (from UsedBytes) plus open-session reservations, per owner
	StagingQuotaBytes int64         // sum of declared sizes of all open sessions, all owners
	MaxOpenPerOwner   int           // concurrent open sessions per owner
	MaxSessions       int           // total sessions tracked (any state)
}

// DefaultLimits are the documented defaults (docs/features/upload-sessions.md).
func DefaultLimits() Limits {
	return Limits{
		MaxFileBytes:      1 << 30, // 1 GiB
		PartBytes:         8 << 20, // 8 MiB
		MaxParts:          10000,   // S3-compatible ceiling
		SessionTTL:        24 * time.Hour,
		OwnerQuotaBytes:   10 << 30, // 10 GiB
		StagingQuotaBytes: 20 << 30, // 20 GiB
		MaxOpenPerOwner:   8,
		MaxSessions:       10000,
	}
}

// Validate refuses limits that would make the manager unsafe or unusable.
func (l Limits) Validate() error {
	switch {
	case l.PartBytes < 64<<10 || l.PartBytes > 64<<20:
		return errors.New("part size must be between 64 KiB and 64 MiB")
	case l.MaxFileBytes < 1:
		return errors.New("max file size must be positive")
	case l.MaxParts < 1 || l.MaxParts > 10000:
		return errors.New("max parts must be 1..10000")
	case (l.MaxFileBytes+l.PartBytes-1)/l.PartBytes > int64(l.MaxParts):
		return errors.New("max file size needs more parts than allowed; raise the part size")
	case l.SessionTTL < time.Minute || l.SessionTTL > 7*24*time.Hour:
		return errors.New("session TTL must be 1 minute..7 days")
	case l.OwnerQuotaBytes < l.MaxFileBytes:
		return errors.New("owner quota must be at least the max file size")
	case l.StagingQuotaBytes < l.MaxFileBytes:
		return errors.New("staging quota must be at least the max file size")
	case l.MaxOpenPerOwner < 1 || l.MaxSessions < 1:
		return errors.New("session caps must be positive")
	}
	return nil
}

// Part is one received chunk.
type Part struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Session is one upload session. Exported fields are persisted in the index; the
// gateway builds client responses from them explicitly (never by marshalling Session).
type Session struct {
	ID        string        `json:"id"`
	OwnerID   string        `json:"owner_id"`
	Filename  string        `json:"filename"`
	Purpose   string        `json:"purpose"`
	SessionID string        `json:"session_id,omitempty"` // optional chat session the file belongs to
	Size      int64         `json:"size"`
	SHA256    string        `json:"sha256"`
	PartSize  int64         `json:"part_size"`
	PartCount int           `json:"part_count"`
	Parts     map[int]*Part `json:"parts"`
	State     State         `json:"state"`
	Error     string        `json:"error,omitempty"` // fixed, client-safe reason for StateFailed
	FileID    string        `json:"file_id,omitempty"`
	CreatedAt int64         `json:"created_at"`
	ExpiresAt int64         `json:"expires_at"`
	// Writers are part writes in progress on any replica (shared mode only): random token ->
	// unix expiry. A session with a live writer is busy for Complete, Abort, Purge and Sweep.
	Writers map[string]int64 `json:"writers,omitempty"`
	// CompletingUntil is the completion lease (shared mode only): while StateCompleting and not
	// past this unix time, another replica is assembling the file; after it, the completion is
	// treated as abandoned and the session is open again (the parts are intact).
	CompletingUntil int64 `json:"completing_until,omitempty"`
	inflight        int   // part writes in progress on this replica (not persisted)
}

// busy reports whether a part write is in progress (this replica, or a live lease of another).
func (s *Session) busy(now time.Time) bool {
	if s.inflight > 0 {
		return true
	}
	for _, exp := range s.Writers {
		if now.Unix() < exp {
			return true
		}
	}
	return false
}

// completing reports whether a completion is running (shared mode: its lease has not expired).
func (s *Session) completing(now time.Time) bool {
	return s.State == StateCompleting && (s.CompletingUntil == 0 || now.Unix() < s.CompletingUntil)
}

// ExpectedPartSize returns the exact byte length part n (1-based) must have.
func (s *Session) ExpectedPartSize(n int) int64 {
	if n < s.PartCount {
		return s.PartSize
	}
	return s.Size - int64(s.PartCount-1)*s.PartSize
}

// clone copies a session so callers never share mutable state with the manager.
func (s *Session) clone() *Session {
	cp := *s
	cp.Parts = make(map[int]*Part, len(s.Parts))
	for n, p := range s.Parts {
		pc := *p
		cp.Parts[n] = &pc
	}
	cp.Writers = nil // internal leases never leave the manager
	return &cp
}

// ReceivedBytes is the total size of the parts received so far.
func (s *Session) ReceivedBytes() int64 {
	var n int64
	for _, p := range s.Parts {
		n += p.Size
	}
	return n
}

// CreateRequest is the validated input for Create. The caller sanitizes Filename.
type CreateRequest struct {
	OwnerID   string
	Filename  string
	Purpose   string
	SessionID string
	Size      int64
	SHA256    string // lowercase hex, required
}

// Assembled is the verified file handed to a Finalizer.
type Assembled struct {
	Path      string // owner-only file inside the manager root; the Finalizer must move or copy it
	Size      int64
	SHA256    string
	MediaType string
	Session   *Session // copy of the session (owner, filename, purpose)
}

// Finalizer stores an assembled file and returns its durable file id. It must move the
// file out of Assembled.Path (rename) or copy it; the manager deletes whatever remains.
type Finalizer func(a Assembled) (fileID string, err error)

// Manager owns all upload sessions under one root directory.
type Manager struct {
	root      string
	index     string
	limits    Limits
	policy    *Policy
	usedBytes func(owner string) int64 // stored bytes per owner (from the attachment store)
	now       func() time.Time
	mu        sync.Mutex
	sessions  map[string]*Session
	// shared is set in shared mode (UseShared); held is the lock of the write in progress.
	// Both are guarded by mu.
	shared *sharedindex.Tracker
	held   sharedindex.Held
}

// Shared-mode lease lengths. A part write holds a short lease that the writing replica renews
// every writerRenewEvery while the body streams (PC-RS-1 finding, 2026-12-12): when that replica
// dies mid-part, the other replicas see the session free again within writerLease (90 s), not
// after the 15 minutes a single long lease used to block completion for. An assembly of the
// largest file is bounded by disk speed and keeps one long lease.
const (
	writerLease   = 90 * time.Second
	completeLease = 30 * time.Minute
)

// writerRenewEvery is how often a streaming part write renews its lease; a third of the lease,
// so two missed renewals (a slow lock round) still leave it valid. A variable for tests only.
var writerRenewEvery = 30 * time.Second

var (
	idPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hexSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// tempPattern matches the files that gateway code makes in the staging folder while it receives or writes one
	// (os.CreateTemp puts a number in place of the "*"): an upload in one request, a job's artifact, an export and
	// a file from a node's work copy.
	tempPattern = regexp.MustCompile(`^(?:(?:file|artifact|export)-[0-9]{1,20}\.tmp|node-delta-[0-9]{1,20})$`)
)

// tempMaxAge is how long such a file may go without a write before it counts as left behind: its writer moves or
// removes it within seconds of the last write.
const tempMaxAge = time.Hour

// ValidID reports whether s has the shape of a session id (used by the router).
func ValidID(s string) bool { return idPattern.MatchString(s) }

// ValidSHA256 reports whether s is a lowercase hex SHA-256 digest.
func ValidSHA256(s string) bool { return hexSHA256.MatchString(s) }

// NewManager prepares root (0700), loads the durable index and removes orphaned data.
//
// Parameters: root — directory owned by the gateway, on the same filesystem as the
// attachment store so finalization is a rename; limits — validated here; policy — the
// file-type allow-list; usedBytes — stored bytes per owner, may be nil.
//
// SECURITY: fails closed on an unreadable or corrupt index rather than starting empty and
// losing track of reserved quota or staged data (CWE-636).
func NewManager(root string, limits Limits, policy *Policy, usedBytes func(string) int64) (*Manager, error) {
	m, err := newManager(root, limits, policy, usedBytes)
	if err != nil {
		return nil, err
	}
	if err := m.load(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.removeOrphansLocked()
	m.mu.Unlock()
	return m, nil
}

// OpenManager is NewManager without the orphan cleanup, for a root that several gateway
// replicas share (a ReadWriteMany volume): the cleanup must wait for the deployment-wide lock,
// so the caller follows with EnableShared before serving requests (PRC-A-02 / PRC-B-09).
func OpenManager(root string, limits Limits, policy *Policy, usedBytes func(string) int64) (*Manager, error) {
	m, err := newManager(root, limits, policy, usedBytes)
	if err != nil {
		return nil, err
	}
	if err := m.load(); err != nil {
		return nil, err
	}
	return m, nil
}

// EnableShared switches a manager from OpenManager to shared mode: c is the deployment-wide
// lock and version of the index. The index is reloaded and orphans are cleaned under the lock;
// another replica's assembly or part write in progress is left alone.
//
// SECURITY: fails closed when the coordinator cannot be reached (CWE-636).
func (m *Manager) EnableShared(c sharedindex.Coordinator) error {
	if c == nil {
		return errors.New("upload coordinator required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	h, err := c.Lock()
	if err != nil {
		return fmt.Errorf("shared upload index: %w", err)
	}
	defer h.Release()
	v, err := c.Version()
	if err != nil {
		return fmt.Errorf("shared upload index: %w", err)
	}
	m.shared = &sharedindex.Tracker{C: c}
	if err := m.reloadLocked(); err != nil {
		m.shared = nil
		return err
	}
	m.shared.Seen(v)
	m.removeOrphansLocked()
	return nil
}

// newManager validates the arguments and prepares root; the caller loads the index.
func newManager(root string, limits Limits, policy *Policy, usedBytes func(string) int64) (*Manager, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if policy == nil {
		return nil, errors.New("upload policy required")
	}
	root = filepath.Clean(root)
	if root == "" || root == "." || !filepath.IsAbs(root) {
		return nil, errors.New("upload root must be an absolute path")
	}
	// SECURITY: owner-only directory; staged data is user content (NIST AC-3, CWE-276).
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("creating upload root: %w", err)
	}
	if usedBytes == nil {
		usedBytes = func(string) int64 { return 0 }
	}
	return &Manager{root: root, index: filepath.Join(root, "sessions.json"), limits: limits, policy: policy,
		usedBytes: usedBytes, now: time.Now, sessions: map[string]*Session{}}, nil
}

// Limits returns the effective limits (for client responses and capabilities).
func (m *Manager) Limits() Limits { return m.limits }

// Policy returns the file-type policy.
func (m *Manager) Policy() *Policy { return m.policy }

// load reads the durable index at start.
func (m *Manager) load() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reloadLocked()
}

// reloadLocked replaces the in-memory sessions with the index on disk (at start, and in shared
// mode whenever another replica changed it). Caller holds m.mu.
func (m *Manager) reloadLocked() error {
	data, err := os.ReadFile(m.index)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("reading upload index: %w", err)
	}
	var list []*Session
	if err == nil {
		if err := json.Unmarshal(data, &list); err != nil {
			return fmt.Errorf("invalid upload index: %w", err)
		}
	}
	now := m.now()
	sessions := make(map[string]*Session, len(list))
	for _, s := range list {
		// SECURITY: the index is re-validated on load; a tampered id could otherwise
		// become a path component (CWE-22).
		if s == nil || !idPattern.MatchString(s.ID) || s.PartCount < 1 || s.PartSize < 1 {
			continue
		}
		if s.Parts == nil {
			s.Parts = map[int]*Part{}
		}
		if s.State == StateCompleting && (m.shared == nil || !s.completing(now)) {
			// The gateway (or, in shared mode, the replica holding the lease) stopped
			// mid-completion; the parts are intact, so let the client retry.
			s.State, s.CompletingUntil = StateOpen, 0
		}
		if old := m.sessions[s.ID]; old != nil {
			s.inflight = old.inflight // this replica's own writes in progress survive a reload
		}
		sessions[s.ID] = s
	}
	m.sessions = sessions
	return nil
}

// saveLocked writes the index atomically (temp file + rename), owner-only. In shared mode the
// lock is checked right before the rename and the version raised right after it; when the write
// fails, the in-memory copy (already changed by the caller) is marked stale so the next call
// reloads the index from disk instead of serving a change that was never stored.
func (m *Manager) saveLocked() error {
	err := m.writeIndexLocked()
	if err != nil && m.shared != nil {
		m.shared.Seen(-1)
	}
	return err
}

// writeIndexLocked does the work of saveLocked.
func (m *Manager) writeIndexLocked() error {
	list := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	data, err := json.Marshal(list)
	if err != nil {
		return fmt.Errorf("encoding upload index: %w", err)
	}
	tmp := m.index + ".tmp"
	if m.held != nil {
		// SECURITY: a per-writer temp name, so two replicas never share one temp file (CWE-377).
		var raw [8]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return fmt.Errorf("writing upload index: %w", err)
		}
		tmp = m.index + "." + hex.EncodeToString(raw[:]) + ".tmp"
	}
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("writing upload index: %w", err)
	}
	if m.held != nil {
		// SECURITY: never replace the index without the lock (CWE-362).
		if err := m.held.Check(); err != nil {
			_ = os.Remove(tmp)
			return ErrBusy
		}
	}
	if err := replacefile.Rename(tmp, m.index); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replacing upload index: %w", err)
	}
	if m.held != nil {
		v, err := m.held.Bump()
		if err != nil {
			// The new index is in place; other replicas pick it up with the next bump.
			return nil
		}
		m.shared.Seen(v)
	}
	return nil
}

// syncReadLocked reloads the index when another replica changed it (shared mode only). If the
// coordinator cannot answer, the last loaded copy is used: reads stay available, every write
// still fails closed in beginWriteLocked. Caller holds m.mu.
func (m *Manager) syncReadLocked() {
	if m.shared == nil {
		return
	}
	stale, v, err := m.shared.Stale()
	if err != nil || !stale {
		return
	}
	if m.reloadLocked() == nil {
		m.shared.Seen(v)
	}
}

// beginWriteLocked takes the deployment-wide lock and reloads a changed index (shared mode);
// in local mode it does nothing and returns nil. Caller holds m.mu and must call endWriteLocked.
//
// SECURITY: fail closed (CWE-636): no lock, no write; the client gets "busy" and retries.
func (m *Manager) beginWriteLocked() (sharedindex.Held, error) {
	if m.shared == nil {
		return nil, nil
	}
	h, err := m.shared.C.Lock()
	if err != nil {
		return nil, ErrBusy
	}
	stale, v, err := m.shared.Stale()
	if err != nil {
		h.Release()
		return nil, ErrBusy
	}
	if stale {
		if err := m.reloadLocked(); err != nil {
			h.Release()
			return nil, ErrBusy
		}
		m.shared.Seen(v)
	}
	m.held = h
	return h, nil
}

// endWriteLocked releases the lock taken by beginWriteLocked (nil-safe). Caller holds m.mu.
func (m *Manager) endWriteLocked(h sharedindex.Held) {
	if h != nil {
		h.Release()
		m.held = nil
	}
}

// newLeaseToken returns a random writer token (shared mode).
func newLeaseToken() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// removeOrphansLocked deletes staging directories and assembly files that no session owns
// (left by a crash). Only names that match the id pattern are touched. In shared mode the
// caller holds the deployment-wide lock, and the data of a completion another replica is
// running (a live completion lease) is kept. Caller holds m.mu.
func (m *Manager) removeOrphansLocked() {
	m.SweepTemp()
	entries, err := os.ReadDir(m.root)
	if err != nil {
		return
	}
	now := m.now()
	for _, e := range entries {
		name := e.Name()
		id := name
		if ext := filepath.Ext(name); ext == ".assemble" {
			id = name[:len(name)-len(ext)]
			// An assembly file never survives a restart: completion restarts from parts.
			if s, ok := m.sessions[id]; idPattern.MatchString(id) && (!ok || !s.completing(now)) {
				_ = os.Remove(filepath.Join(m.root, name))
			}
			continue
		}
		if !idPattern.MatchString(id) {
			continue
		}
		if s, ok := m.sessions[id]; !ok || (s.State != StateOpen && !s.completing(now)) {
			_ = os.RemoveAll(filepath.Join(m.root, id))
		}
	}
}

// SweepTemp deletes the half-written files that a gateway stopped in the middle of a write left in the staging
// folder, and returns how many. The gateway calls it from time to time; it also runs at start. In shared mode another
// replica's file in progress is kept, because it is newer than tempMaxAge.
//
// SECURITY: user content does not stay behind after a crash (CWE-459, NIST SI-12). Only regular files with the
// gateway's own temporary names are deleted, never a link's target or a session's data (CWE-59).
func (m *Manager) SweepTemp() int {
	entries, err := os.ReadDir(m.root)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !tempPattern.MatchString(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		if st, err := e.Info(); err == nil && m.now().Sub(st.ModTime()) > tempMaxAge && os.Remove(filepath.Join(m.root, e.Name())) == nil {
			n++
		}
	}
	return n
}

// sessionDir returns the staging directory of a validated session id.
func (m *Manager) sessionDir(id string) string { return filepath.Join(m.root, id) }

// partPath returns the file for part n of session id; both are validated by the caller.
func (m *Manager) partPath(id string, n int) string {
	return filepath.Join(m.sessionDir(id), strconv.Itoa(n)+".part")
}

// getOwnedLocked returns the caller's session or ErrNotFound.
//
// SECURITY: an id owned by someone else yields the same error as a missing id, so the
// API cannot be used to probe other owners' sessions (CWE-639, CWE-204).
func (m *Manager) getOwnedLocked(owner, id string) (*Session, error) {
	if !idPattern.MatchString(id) {
		return nil, ErrNotFound
	}
	s, ok := m.sessions[id]
	if !ok || s.OwnerID != owner || m.now().Unix() >= s.ExpiresAt {
		return nil, ErrNotFound
	}
	return s, nil
}

// Create opens a session after validating the request and reserving quota.
//
// Returns a copy of the new session, or ErrInvalid, ErrTooLarge, ErrType, ErrQuota.
func (m *Manager) Create(req CreateRequest) (*Session, error) {
	if req.OwnerID == "" || req.Filename == "" {
		return nil, ErrInvalid
	}
	if req.Size < 1 {
		return nil, fmt.Errorf("%w: size must be at least 1 byte", ErrInvalid)
	}
	if req.Size > m.limits.MaxFileBytes {
		return nil, ErrTooLarge
	}
	if !hexSHA256.MatchString(req.SHA256) {
		return nil, fmt.Errorf("%w: sha256 must be 64 lowercase hex characters", ErrInvalid)
	}
	// SECURITY: refuse a disallowed extension before any bytes are accepted; the content
	// is checked again by sniffing at completion (CWE-434).
	if !m.policy.AllowsName(req.Filename) {
		return nil, fmt.Errorf("%w: extension not allowed", ErrType)
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, fmt.Errorf("generating upload id: %w", err)
	}
	now := m.now()
	parts := int((req.Size + m.limits.PartBytes - 1) / m.limits.PartBytes)
	s := &Session{
		ID: hex.EncodeToString(raw[:]), OwnerID: req.OwnerID, Filename: req.Filename, Purpose: req.Purpose,
		SessionID: req.SessionID, Size: req.Size, SHA256: req.SHA256, PartSize: m.limits.PartBytes,
		PartCount: parts, Parts: map[int]*Part{}, State: StateOpen,
		CreatedAt: now.Unix(), ExpiresAt: now.Add(m.limits.SessionTTL).Unix(),
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	h, err := m.beginWriteLocked()
	if err != nil {
		return nil, err
	}
	defer m.endWriteLocked(h)
	m.sweepLocked(now)
	if len(m.sessions) >= m.limits.MaxSessions {
		return nil, ErrQuota
	}
	var ownerOpen int
	var ownerStaged, globalStaged int64
	for _, o := range m.sessions {
		if o.State != StateOpen && o.State != StateCompleting {
			continue
		}
		globalStaged += o.Size
		if o.OwnerID == req.OwnerID {
			ownerOpen++
			ownerStaged += o.Size
		}
	}
	// SECURITY: quota covers stored files plus every byte this owner may still upload, so
	// parallel sessions cannot overshoot it (CWE-770).
	switch {
	case ownerOpen >= m.limits.MaxOpenPerOwner:
		return nil, fmt.Errorf("%w: too many open upload sessions", ErrQuota)
	case m.usedBytes(req.OwnerID)+ownerStaged+req.Size > m.limits.OwnerQuotaBytes:
		return nil, fmt.Errorf("%w: storage quota", ErrQuota)
	case globalStaged+req.Size > m.limits.StagingQuotaBytes:
		return nil, fmt.Errorf("%w: gateway staging space", ErrQuota)
	}
	if err := os.Mkdir(m.sessionDir(s.ID), 0o700); err != nil {
		return nil, fmt.Errorf("creating upload directory: %w", err)
	}
	m.sessions[s.ID] = s
	if err := m.saveLocked(); err != nil {
		delete(m.sessions, s.ID)
		_ = os.RemoveAll(m.sessionDir(s.ID))
		return nil, err
	}
	return s.clone(), nil
}

// Get returns a copy of the caller's session.
func (m *Manager) Get(owner, id string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.syncReadLocked()
	s, err := m.getOwnedLocked(owner, id)
	if err != nil {
		return nil, err
	}
	return s.clone(), nil
}

// PutPart streams part n of the caller's session from body.
//
// Parameters: n — 1-based part number; body — the raw bytes (the caller also bounds the
// HTTP body); sha — required lowercase hex SHA-256 of the part.
// Returns a copy of the session, or ErrNotFound, ErrInvalid, ErrConflict, ErrChecksum,
// ErrTooLarge, ErrIncomplete (short body).
//
// SECURITY: reads at most the expected part size plus one byte, so an oversized body is
// detected without storing it (CWE-400). The part is written to a private temp file and
// only renamed into place after its digest is verified; an existing part with a different
// digest is never overwritten (CWE-367 is avoided by the rename-under-lock check).
func (m *Manager) PutPart(owner, id string, n int, body io.Reader, sha string) (*Session, error) {
	if !hexSHA256.MatchString(sha) {
		return nil, fmt.Errorf("%w: part sha256 required", ErrInvalid)
	}
	m.mu.Lock()
	h, err := m.beginWriteLocked()
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	s, err := m.getOwnedLocked(owner, id)
	if err != nil {
		m.endWriteLocked(h)
		m.mu.Unlock()
		return nil, err
	}
	if n < 1 || n > s.PartCount {
		m.endWriteLocked(h)
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: part number out of range", ErrInvalid)
	}
	if s.State != StateOpen {
		m.endWriteLocked(h)
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: session is %s", ErrConflict, s.State)
	}
	if p, ok := s.Parts[n]; ok {
		m.endWriteLocked(h)
		m.mu.Unlock()
		if p.SHA256 == sha {
			// Idempotent retry: the body is not needed, the stored part already matches.
			return m.Get(owner, id)
		}
		return nil, fmt.Errorf("%w: part already received with a different digest", ErrConflict)
	}
	want := s.ExpectedPartSize(n)
	// token is this write's lease in the shared index (shared mode only): other replicas see
	// the session as busy until it is removed or expires (CWE-367).
	token := ""
	if m.shared != nil {
		if token, err = newLeaseToken(); err != nil {
			m.endWriteLocked(h)
			m.mu.Unlock()
			return nil, fmt.Errorf("generating write lease: %w", err)
		}
		if s.Writers == nil {
			s.Writers = map[string]int64{}
		}
		// SECURITY: bounded lease map (CWE-770): at most one write per part can be useful.
		if len(s.Writers) >= s.PartCount+4 {
			m.endWriteLocked(h)
			m.mu.Unlock()
			return nil, ErrBusy
		}
		s.Writers[token] = m.now().Add(writerLease).Unix()
		if err := m.saveLocked(); err != nil {
			delete(s.Writers, token)
			m.endWriteLocked(h)
			m.mu.Unlock()
			return nil, err
		}
	}
	m.endWriteLocked(h)
	s.inflight++
	dir := m.sessionDir(id)
	m.mu.Unlock()

	// current returns this write's session after a reload (shared mode), or s itself.
	current := func() *Session {
		cur, ok := m.sessions[id]
		if !ok {
			return nil
		}
		if m.shared == nil {
			if cur != s {
				return nil
			}
			return cur
		}
		if _, ok := cur.Writers[token]; !ok {
			return nil // the session was aborted, swept or replaced meanwhile
		}
		return cur
	}
	// release ends the write: drops the local count and, in shared mode, the lease. Caller
	// holds m.mu and the write lock (h2) when shared.
	release := func() {
		if cur, ok := m.sessions[id]; ok {
			if cur.inflight > 0 {
				cur.inflight--
			}
			if token != "" && cur.Writers != nil {
				if _, had := cur.Writers[token]; had {
					delete(cur.Writers, token)
					_ = m.saveLocked()
				}
			}
		}
	}
	// SECURITY: renew this write's lease while the body streams, so a live slow upload keeps
	// the session busy on every replica (CWE-367) while a dead replica's lease lapses within
	// writerLease (CWE-636: fail open for the session, never for the data, because Complete
	// still verifies every part and the whole-file digest). stopRenew must run before m.mu is
	// taken again below: the renewer itself takes m.mu.
	stopRenew := func() {}
	if token != "" {
		stopRenew = m.renewWriter(id, token)
	}
	fail := func(e error) (*Session, error) {
		stopRenew()
		m.mu.Lock()
		defer m.mu.Unlock()
		h2, lerr := m.beginWriteLocked()
		if lerr == nil {
			release()
			m.endWriteLocked(h2)
		} else if cur, ok := m.sessions[id]; ok && cur.inflight > 0 {
			cur.inflight-- // the lease expires on its own (writerLease)
		}
		return nil, e
	}
	tmp, err := os.CreateTemp(dir, "tmp-*")
	if err != nil {
		return fail(fmt.Errorf("creating part file: %w", err))
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = tmp.Close(); _ = os.Remove(tmpName) }
	hs := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmp, hs), io.LimitReader(body, want+1))
	if err != nil {
		cleanup()
		return fail(fmt.Errorf("%w: reading part body", ErrIncomplete))
	}
	switch {
	case written > want:
		cleanup()
		return fail(ErrTooLarge)
	case written < want:
		cleanup()
		return fail(fmt.Errorf("%w: part %d must be exactly %d bytes", ErrIncomplete, n, want))
	}
	if got := hex.EncodeToString(hs.Sum(nil)); got != sha {
		cleanup()
		return fail(ErrChecksum)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fail(fmt.Errorf("syncing part: %w", err))
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fail(fmt.Errorf("closing part: %w", err))
	}

	stopRenew()
	m.mu.Lock()
	defer m.mu.Unlock()
	h2, err := m.beginWriteLocked()
	if err != nil {
		_ = os.Remove(tmpName)
		if cur, ok := m.sessions[id]; ok && cur.inflight > 0 {
			cur.inflight--
		}
		return nil, err
	}
	defer m.endWriteLocked(h2)
	// Re-check under the lock: the session may have been aborted or expired, or a
	// concurrent request (on any replica) may have stored the same part while this one was
	// streaming.
	cur := current()
	if cur == nil || cur.State != StateOpen {
		_ = os.Remove(tmpName)
		release()
		return nil, ErrNotFound
	}
	if p, ok := cur.Parts[n]; ok {
		_ = os.Remove(tmpName)
		release()
		if p.SHA256 == sha {
			return cur.clone(), nil
		}
		return nil, fmt.Errorf("%w: part already received with a different digest", ErrConflict)
	}
	if err := replacefile.Rename(tmpName, m.partPath(id, n)); err != nil {
		_ = os.Remove(tmpName)
		release()
		return nil, fmt.Errorf("storing part: %w", err)
	}
	cur.Parts[n] = &Part{Size: written, SHA256: sha}
	if cur.inflight > 0 {
		cur.inflight--
	}
	if token != "" {
		delete(cur.Writers, token)
	}
	if err := m.saveLocked(); err != nil {
		delete(cur.Parts, n)
		_ = os.Remove(m.partPath(id, n))
		return nil, err
	}
	return cur.clone(), nil
}

// renewWriter starts renewing the shared-mode write lease token of session id every
// writerRenewEvery and returns the function that stops it (idempotent; it waits for a renewal in
// progress, so the caller must not hold m.mu when calling it).
//
// A renewal that cannot take the shared lock or save is skipped: the lease then lapses on its
// own, which only makes the session look free to the other replicas sooner. The finishing write
// re-checks its token under the lock (current), so a lapsed lease never stores a part into a
// session that was completed, aborted or swept meanwhile.
func (m *Manager) renewWriter(id, token string) func() {
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(writerRenewEvery)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
			}
			m.mu.Lock()
			if h, err := m.beginWriteLocked(); err == nil {
				// SECURITY: only an existing lease of this write is extended; a lease removed by
				// an abort or sweep is never brought back (CWE-367).
				if cur, ok := m.sessions[id]; ok && cur.State == StateOpen {
					if _, had := cur.Writers[token]; had {
						cur.Writers[token] = m.now().Add(writerLease).Unix()
						_ = m.saveLocked()
					}
				}
				m.endWriteLocked(h)
			}
			m.mu.Unlock()
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(stop); <-done }) }
}

// Complete assembles and verifies the caller's session and finalizes it.
//
// Idempotent: completing an already completed session returns it again (same FileID).
// Returns a copy of the session, or ErrNotFound, ErrBusy, ErrIncomplete, ErrChecksum,
// ErrType, ErrConflict. On ErrChecksum or ErrType the session becomes StateFailed and
// its parts are discarded (the client must start a new session).
//
// SECURITY: the whole-file digest is computed from the bytes actually read back from
// disk, not from the per-part claims (NIST SI-7); the type policy sniffs the assembled
// content (CWE-434).
func (m *Manager) Complete(owner, id string, finalize Finalizer) (*Session, error) {
	m.mu.Lock()
	h, err := m.beginWriteLocked()
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	unlock := func() { m.endWriteLocked(h); m.mu.Unlock() }
	s, err := m.getOwnedLocked(owner, id)
	if err != nil {
		unlock()
		return nil, err
	}
	now := m.now()
	switch {
	case s.State == StateCompleted:
		cp := s.clone()
		unlock()
		return cp, nil
	case s.State == StateFailed:
		unlock()
		return nil, fmt.Errorf("%w: %s", ErrConflict, s.Error)
	case s.completing(now):
		unlock()
		return nil, ErrBusy
	}
	if s.busy(now) {
		unlock()
		return nil, ErrBusy
	}
	if len(s.Parts) != s.PartCount {
		unlock()
		return nil, fmt.Errorf("%w: %d of %d parts received", ErrIncomplete, len(s.Parts), s.PartCount)
	}
	s.State = StateCompleting
	if m.shared != nil {
		// SECURITY: the completion lease tells every replica that this one assembles the file;
		// it expires if this replica dies, and the session opens again (CWE-367, CWE-636).
		s.CompletingUntil = now.Add(completeLease).Unix()
		if err := m.saveLocked(); err != nil {
			s.State, s.CompletingUntil = StateOpen, 0
			unlock()
			return nil, err
		}
	}
	lease := s.CompletingUntil
	snapshot := s.clone()
	unlock()

	fileID, ferr := m.assemble(snapshot, finalize)

	m.mu.Lock()
	defer m.mu.Unlock()
	h2, lerr := m.beginWriteLocked()
	if lerr != nil {
		// The file (if finalized) belongs to the store; the session stays completing until
		// its lease expires, then opens again (shared mode only: local mode never fails here).
		if ferr == nil {
			return nil, ErrBusy
		}
		return nil, ferr
	}
	defer m.endWriteLocked(h2)
	cur, ok := m.sessions[id]
	if !ok || (m.shared == nil && cur != s) || (m.shared != nil && (cur.State != StateCompleting || cur.CompletingUntil != lease)) {
		// Swept or aborted while completing: whatever was finalized belongs to the store now.
		return nil, ErrNotFound
	}
	s = cur
	s.CompletingUntil = 0
	switch {
	case ferr == nil:
		s.State, s.FileID = StateCompleted, fileID
		_ = os.RemoveAll(m.sessionDir(id))
		s.Parts = map[int]*Part{}
	case errors.Is(ferr, ErrChecksum) || errors.Is(ferr, ErrType):
		s.State = StateFailed
		// SECURITY: a fixed, client-safe reason; the detailed error is not stored.
		if errors.Is(ferr, ErrChecksum) {
			s.Error = "sha256 of the assembled file does not match"
		} else {
			s.Error = "file type not allowed"
		}
		_ = os.RemoveAll(m.sessionDir(id))
		s.Parts = map[int]*Part{}
	default:
		// Transient (disk or store) failure: parts are intact, allow a retry.
		s.State = StateOpen
	}
	if err := m.saveLocked(); err != nil && ferr == nil {
		return nil, err
	}
	if ferr != nil {
		return nil, ferr
	}
	return s.clone(), nil
}

// assemble concatenates parts into <root>/<id>.assemble, verifies size, digest and type,
// then calls finalize. The assembly file is always removed afterwards.
func (m *Manager) assemble(s *Session, finalize Finalizer) (string, error) {
	out := filepath.Join(m.root, s.ID+".assemble")
	f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) && s.CompletingUntil != 0 {
		// Shared mode: this replica holds the completion lease, so a leftover file is from a
		// replica whose lease expired (it died mid-assembly). Remove it and start over.
		_ = os.Remove(out)
		f, err = os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	}
	if err != nil {
		return "", fmt.Errorf("creating assembly file: %w", err)
	}
	defer os.Remove(out) // no-op once the finalizer has renamed it
	h := sha256.New()
	head := make([]byte, 0, 512)
	var total int64
	for n := 1; n <= s.PartCount; n++ {
		pf, err := os.Open(m.partPath(s.ID, n))
		if err != nil {
			f.Close()
			return "", fmt.Errorf("opening part: %w", err)
		}
		// SECURITY: copy at most the expected size; a part file that grew on disk cannot
		// inflate the result (CWE-400).
		want := s.ExpectedPartSize(n)
		buf := make([]byte, 64<<10)
		var copied int64
		for copied < want {
			chunk := buf
			if rem := want - copied; rem < int64(len(chunk)) {
				chunk = chunk[:rem]
			}
			k, rerr := pf.Read(chunk)
			if k > 0 {
				if len(head) < cap(head) {
					head = append(head, chunk[:min(k, cap(head)-len(head))]...)
				}
				if _, werr := f.Write(chunk[:k]); werr != nil {
					pf.Close()
					f.Close()
					return "", fmt.Errorf("writing assembly: %w", werr)
				}
				h.Write(chunk[:k])
				copied += int64(k)
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				pf.Close()
				f.Close()
				return "", fmt.Errorf("reading part: %w", rerr)
			}
		}
		pf.Close()
		total += copied
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return "", fmt.Errorf("syncing assembly: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("closing assembly: %w", err)
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if total != s.Size || digest != s.SHA256 {
		return "", ErrChecksum
	}
	// SECURITY: documents are checked whole (documents.go); other types by name and head.
	mediaType, err := m.policy.CheckPath(s.Filename, head, out)
	if err != nil {
		return "", err
	}
	fileID, err := finalize(Assembled{Path: out, Size: total, SHA256: digest, MediaType: mediaType, Session: s})
	if err != nil {
		return "", err
	}
	return fileID, nil
}

// Abort deletes the caller's session and its staged parts. A completed session is only
// forgotten; its finalized file is not affected.
func (m *Manager) Abort(owner, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, err := m.beginWriteLocked()
	if err != nil {
		return err
	}
	defer m.endWriteLocked(h)
	s, err := m.getOwnedLocked(owner, id)
	if err != nil {
		return err
	}
	if now := m.now(); s.completing(now) || s.busy(now) {
		return ErrBusy
	}
	delete(m.sessions, id)
	_ = os.RemoveAll(m.sessionDir(id))
	return m.saveLocked()
}

// OwnerUsage reports how many sessions an owner has (in any state, as an operator purge
// would remove them) and how many bytes its open and completing sessions reserve against
// the quota. Completed and failed sessions hold no staged bytes, as in Create.
func (m *Manager) OwnerUsage(owner string) (sessions int, reserved int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.syncReadLocked()
	for _, s := range m.sessions {
		if s.OwnerID != owner {
			continue
		}
		sessions++
		if s.State == StateOpen || s.State == StateCompleting {
			reserved += s.Size
		}
	}
	return sessions, reserved
}

// PurgeOwner aborts every session of owner and deletes its staged parts. Sessions that are
// completing or receiving a part right now are left alone and reported as busy; they
// expire with their session lifetime, or a later purge removes them.
//
// SECURITY: used when an operator deletes a key's data (data minimization); staged bytes
// are removed from disk, not only from the index.
func (m *Manager) PurgeOwner(owner string) (removed, busy int, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, err := m.beginWriteLocked()
	if err != nil {
		return 0, 0, err
	}
	defer m.endWriteLocked(h)
	now := m.now()
	for id, s := range m.sessions {
		if s.OwnerID != owner {
			continue
		}
		if s.completing(now) || s.busy(now) {
			busy++
			continue
		}
		delete(m.sessions, id)
		_ = os.RemoveAll(m.sessionDir(id))
		removed++
	}
	if removed > 0 {
		err = m.saveLocked()
	}
	return removed, busy, err
}

// Sweep reclaims expired sessions. Call it periodically.
func (m *Manager) Sweep() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, err := m.beginWriteLocked()
	if err != nil {
		return 0 // shared index unavailable: the next sweep tries again
	}
	defer m.endWriteLocked(h)
	n := m.sweepLocked(m.now())
	if n > 0 {
		_ = m.saveLocked()
	}
	return n
}

// sweepLocked removes expired sessions that are not busy and returns how many it removed.
func (m *Manager) sweepLocked(now time.Time) int {
	removed := 0
	for id, s := range m.sessions {
		if now.Unix() < s.ExpiresAt || s.completing(now) || s.busy(now) {
			continue
		}
		delete(m.sessions, id)
		_ = os.RemoveAll(m.sessionDir(id))
		removed++
	}
	return removed
}

// StagedBytes reports the bytes received (on disk) across open sessions, for metrics.
func (m *Manager) StagedBytes() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.syncReadLocked()
	var n int64
	for _, s := range m.sessions {
		if s.State == StateOpen || s.State == StateCompleting {
			n += s.ReceivedBytes()
		}
	}
	return n
}
