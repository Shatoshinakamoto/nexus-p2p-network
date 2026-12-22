// Package gateway implements the file attachment surface used by future gateway/node
// agentic workflows.
//
// This first slice provides durable, owner-scoped storage for uploaded chat and
// generated file artifacts. It is intentionally an attachment registry, not the
// later full agentic workspace/archive API.
//
// SECURITY: files are stored under a gateway-owned root using random IDs as the
// only filesystem names. User-supplied names are metadata only and are never
// used as storage paths (NIST AC-3, CWE-22).
//
// Shared mode (UseShared, GATEWAY_UPLOAD_SHARED=on, PRC-A-02 / PRC-B-09, 2026-12-12): several
// gateway replicas mount the same root on a shared volume. Every index change runs under a
// deployment-wide lock and raises a shared version (internal/sharedindex, Redis in
// shared_files.go), so replicas never overwrite each other's index (CWE-362) and reload it
// when another replica changed it. Reads use the last loaded copy while the lock service is
// down; writes fail closed (CWE-636).
package gateway

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/replacefile"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/sharedindex"
)

const maxAttachmentFilenameBytes = 255

// Attachment describes one uploaded or generated artifact. DiskPath is not part of
// the serialized response, but is needed to read and delete the object securely.
type Attachment struct {
	ID            string `json:"id"`
	OwnerKeyID    string `json:"owner_key_id"`
	Filename      string `json:"filename"`
	Purpose       string `json:"purpose"`
	SessionID     string `json:"session_id,omitempty"`
	WorkspaceID   string `json:"workspace_id,omitempty"`
	ContentType   string `json:"mime_type"`
	Size          int64  `json:"bytes"`
	SHA256        string `json:"sha256"`
	CreatedAtUnix int64  `json:"created_at"`
	// State is the availability state (AttachmentAvailable, AttachmentQuarantined,
	// AttachmentRejected). Empty in records written before upload sessions existed, which
	// are treated as available (they predate scanning and were stored only after upload).
	State string `json:"state,omitempty"`
	// ScanStatus is the malware scan state (ScanNotScanned, ScanPending, ScanClean,
	// ScanInfected, ScanError).
	ScanStatus string `json:"scan_status,omitempty"`
	// Source records how the file arrived: "upload" (POST /v1/files), "upload_session",
	// "generated" (an artifact a job produced) or "export" (a ZIP built by POST /v1/exports).
	Source string `json:"source,omitempty"`
	// JobID links a generated artifact to the job that produced it (GET /v1/jobs/{id}/files).
	JobID string `json:"job_id,omitempty"`
	// Provenance of a generated artifact: the node peer id and model that produced it, set by
	// the gateway from its own job record, never from client input.
	PeerID  string `json:"peer_id,omitempty"`
	ModelID string `json:"model_id,omitempty"`
	// ExpiresAtUnix, when non-zero, is when the record and its content are deleted by Sweep.
	ExpiresAtUnix int64  `json:"expires_at,omitempty"`
	DiskPath      string `json:"-"`
}

// Artifact sources: records with these sources are listed and served by /v1/artifacts.
const (
	SourceGenerated = "generated"
	SourceExport    = "export"
)

// isArtifact reports whether a record is an artifact (job output or export) rather than an
// upload.
func (a *Attachment) isArtifact() bool {
	return a.Source == SourceGenerated || a.Source == SourceExport
}

// Attachment availability and scan states (docs/features/upload-sessions.md).
const (
	AttachmentAvailable   = "available"
	AttachmentQuarantined = "quarantined"
	AttachmentRejected    = "rejected"

	ScanNotScanned = "not_scanned" // no scanner is configured
	ScanPending    = "pending"
	ScanClean      = "clean"
	ScanInfected   = "infected"
	ScanError      = "error" // the scanner failed; the file stays quarantined and is retried
)

// ErrAttachmentNotReady is returned when content is requested for a file that is still
// quarantined or was rejected by the scanner.
var ErrAttachmentNotReady = errors.New("attachment not available")

// available reports whether content may be served or sent to a node.
//
// SECURITY: only an explicit available state (or a legacy record without a state) is
// released; quarantined and rejected files fail closed (NIST SI-3, CWE-636).
func (a *Attachment) available() bool {
	return a.State == "" || a.State == AttachmentAvailable
}

// AttachmentStore stores attachment bytes and metadata durably under one root.
// All metadata access is serialized to keep concurrent uploads and deletes safe.
type AttachmentStore struct {
	root  string
	index string
	maxN  int
	mu    sync.Mutex
	items map[string]*Attachment
	order []string
	// shared is set in shared mode; held is the lock of the write in progress. Guarded by mu.
	shared *sharedindex.Tracker
	held   sharedindex.Held
}

// errAttachmentsBusy means the shared index lock could not be taken (shared mode only).
var errAttachmentsBusy = errors.New("attachment store busy")

// NewAttachmentStore prepares the attachment root and loads its durable index. A
// missing index is not an error: a new deployment starts with no attachments.
func NewAttachmentStore(root string, maxCount int) (*AttachmentStore, error) {
	root = filepath.Clean(root)
	if root == "." || root == "" {
		return nil, fmt.Errorf("attachment root must be absolute or non-empty")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("creating attachment root: %w", err)
	}
	if maxCount < 1 {
		maxCount = 10000
	}
	s := &AttachmentStore{root: root, index: filepath.Join(root, "index.json"), maxN: maxCount, items: map[string]*Attachment{}}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *AttachmentStore) load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reloadLocked()
}

// reloadLocked replaces the in-memory records with the index on disk. Caller holds s.mu.
func (s *AttachmentStore) reloadLocked() error {
	f, err := os.Open(s.index)
	if os.IsNotExist(err) {
		s.items, s.order = map[string]*Attachment{}, nil
		return nil
	}
	if err != nil {
		return fmt.Errorf("opening attachment index: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64*1024*1024))
	if err != nil {
		return fmt.Errorf("reading attachment index: %w", err)
	}
	var records []*Attachment
	if err := json.Unmarshal(data, &records); err != nil {
		return fmt.Errorf("invalid attachment index: %w", err)
	}
	s.items, s.order = make(map[string]*Attachment, len(records)), make([]string, 0, len(records))
	for _, rec := range records {
		if rec == nil || !attachmentIDPattern.MatchString(rec.ID) {
			continue
		}
		rec.DiskPath = filepath.Join(s.root, rec.ID)
		// SECURITY: the index is metadata only; the storage name comes from the ID,
		// so a tampered path field cannot point outside the attachment root.
		rec.DiskPath = filepath.Join(s.root, rec.ID)
		s.items[rec.ID] = rec
		s.order = append(s.order, rec.ID)
	}
	return nil
}

// saveLocked persists the index atomically using 0600 permissions. In shared mode a failed write
// marks the in-memory copy stale, so the next call reloads the stored index.
func (s *AttachmentStore) saveLocked() error {
	err := s.writeIndexLocked()
	if err != nil && s.shared != nil {
		s.shared.Seen(-1)
	}
	return err
}

// writeIndexLocked does the work of saveLocked.
func (s *AttachmentStore) writeIndexLocked() error {
	data, err := json.MarshalIndent(s.snapshot(), "", "  ")
	if err != nil {
		return fmt.Errorf("encoding attachment index: %w", err)
	}
	tmp := s.index + ".tmp"
	if s.held != nil {
		// SECURITY: a per-writer temp name on the shared volume (CWE-377).
		tmp = s.index + "." + randHex(8) + ".tmp"
	}
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("writing attachment index: %w", err)
	}
	if s.held != nil {
		// SECURITY: never replace the shared index without the lock (CWE-362).
		if err := s.held.Check(); err != nil {
			_ = os.Remove(tmp)
			return errAttachmentsBusy
		}
	}
	if err := replacefile.Rename(tmp, s.index); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replacing attachment index: %w", err)
	}
	if s.held != nil {
		if v, err := s.held.Bump(); err == nil {
			s.shared.Seen(v)
		}
	}
	return nil
}

// UseShared switches the store to shared mode (see the file comment): c is the
// deployment-wide lock and version of the index. The index is reloaded under the lock.
// Call it once, before serving requests.
func (s *AttachmentStore) UseShared(c sharedindex.Coordinator) error {
	if c == nil {
		return errors.New("attachment coordinator required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shared = &sharedindex.Tracker{C: c}
	h, err := c.Lock()
	if err != nil {
		s.shared = nil
		return fmt.Errorf("shared attachment index: %w", err)
	}
	defer h.Release()
	v, err := c.Version()
	if err == nil {
		err = s.reloadLocked()
	}
	if err != nil {
		s.shared = nil
		return fmt.Errorf("shared attachment index: %w", err)
	}
	s.shared.Seen(v)
	return nil
}

// syncReadLocked reloads the index when another replica changed it (shared mode). If the lock
// service cannot answer, the last loaded copy is used. Caller holds s.mu.
func (s *AttachmentStore) syncReadLocked() {
	if s.shared == nil {
		return
	}
	stale, v, err := s.shared.Stale()
	if err != nil || !stale {
		return
	}
	if s.reloadLocked() == nil {
		s.shared.Seen(v)
	}
}

// beginWriteLocked takes the shared lock and reloads a changed index (shared mode); nil in
// local mode. Caller holds s.mu and calls endWriteLocked.
//
// SECURITY: fail closed (CWE-636): no lock, no write.
func (s *AttachmentStore) beginWriteLocked() (sharedindex.Held, error) {
	if s.shared == nil {
		return nil, nil
	}
	h, err := s.shared.C.Lock()
	if err != nil {
		return nil, errAttachmentsBusy
	}
	stale, v, err := s.shared.Stale()
	if err == nil && stale {
		if err = s.reloadLocked(); err == nil {
			s.shared.Seen(v)
		}
	}
	if err != nil {
		h.Release()
		return nil, errAttachmentsBusy
	}
	s.held = h
	return h, nil
}

// endWriteLocked releases the lock taken by beginWriteLocked (nil-safe).
func (s *AttachmentStore) endWriteLocked(h sharedindex.Held) {
	if h != nil {
		h.Release()
		s.held = nil
	}
}

func (s *AttachmentStore) snapshot() []*Attachment {
	out := make([]*Attachment, 0, len(s.order))
	for _, id := range s.order {
		if rec, ok := s.items[id]; ok {
			// Copy so callers cannot mutate the durable record indirectly.
			cp := *rec
			cp.DiskPath = ""
			out = append(out, &cp)
		}
	}
	return out
}

// Add stores data and returns durable metadata. The caller must already have
// enforced authorization and size limits. The record is available immediately and marked
// not scanned; use AddWith to set the type, state and source explicitly.
func (s *AttachmentStore) Add(ownerKeyID, filename, purpose, sessionID, workspaceID string, data []byte) (*Attachment, error) {
	return s.AddWith(AttachmentMeta{Owner: ownerKeyID, Filename: filename, Purpose: purpose, SessionID: sessionID,
		WorkspaceID: workspaceID, ContentType: http.DetectContentType(data), State: AttachmentAvailable,
		ScanStatus: ScanNotScanned, Source: "upload"}, data)
}

// AttachmentMeta is the metadata for a new attachment. The store fills id, size, digest
// and creation time itself.
type AttachmentMeta struct {
	Owner, Filename, Purpose, SessionID, WorkspaceID string
	ContentType, State, ScanStatus, Source           string
	JobID, PeerID, ModelID                           string
	ExpiresAtUnix                                    int64
}

// AddWith stores in-memory data with explicit metadata.
func (s *AttachmentStore) AddWith(meta AttachmentMeta, data []byte) (*Attachment, error) {
	return s.store(meta, int64(len(data)), sha256HexBytes(data), func(dst string) error {
		return os.WriteFile(dst, data, 0o600)
	})
}

// AddFile takes ownership of a verified file at src (an upload session's assembled file)
// and records it. size and sha256 must already be verified by the caller.
//
// SECURITY: src is moved with rename inside the gateway's data volume, so the bytes that
// were hashed are the bytes stored; a cross-device fallback copies with owner-only
// permissions and removes src.
func (s *AttachmentStore) AddFile(meta AttachmentMeta, src string, size int64, sha string) (*Attachment, error) {
	return s.store(meta, size, sha, func(dst string) error {
		if err := os.Rename(src, dst); err == nil {
			return nil
		}
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
		return os.Remove(src)
	})
}

// store validates meta, writes the content with write(tmpPath) and commits the index.
func (s *AttachmentStore) store(meta AttachmentMeta, size int64, sha string, write func(dst string) error) (*Attachment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, herr := s.beginWriteLocked()
	if herr != nil {
		return nil, herr
	}
	defer s.endWriteLocked(h)
	if len(s.order) >= s.maxN {
		return nil, fmt.Errorf("attachment store is full")
	}
	name, err := safeAttachmentFilename(meta.Filename)
	if err != nil {
		return nil, err
	}
	if !validAttachmentPurpose(meta.Purpose) {
		return nil, fmt.Errorf("invalid purpose")
	}
	if meta.SessionID != "" && !sessionIDPattern.MatchString(meta.SessionID) {
		return nil, fmt.Errorf("invalid session_id")
	}
	if meta.WorkspaceID != "" && !sessionIDPattern.MatchString(meta.WorkspaceID) {
		return nil, fmt.Errorf("invalid workspace_id")
	}
	if meta.JobID != "" && !sessionIDPattern.MatchString(meta.JobID) {
		return nil, fmt.Errorf("invalid job_id")
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, fmt.Errorf("generating attachment id: %w", err)
	}
	rec := &Attachment{
		ID:            hex.EncodeToString(id[:]),
		OwnerKeyID:    meta.Owner,
		Filename:      name,
		Purpose:       meta.Purpose,
		SessionID:     meta.SessionID,
		WorkspaceID:   meta.WorkspaceID,
		ContentType:   meta.ContentType,
		Size:          size,
		SHA256:        sha,
		CreatedAtUnix: time.Now().Unix(),
		State:         meta.State,
		ScanStatus:    meta.ScanStatus,
		Source:        meta.Source,
		JobID:         meta.JobID,
		PeerID:        meta.PeerID,
		ModelID:       meta.ModelID,
		ExpiresAtUnix: meta.ExpiresAtUnix,
	}
	path := filepath.Join(s.root, rec.ID)
	// SECURITY: ID comes from crypto/rand; it is not user controlled, so the path
	// cannot be influenced by upload metadata (CWE-22). Still check that it remains
	// exactly inside root before writing.
	if !strings.HasPrefix(path, filepath.Clean(s.root)+string(filepath.Separator)) {
		return nil, fmt.Errorf("invalid attachment id")
	}
	tmp := path + ".tmp"
	if err := write(tmp); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("writing attachment content: %w", err)
	}
	if err := replacefile.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("finalizing attachment: %w", err)
	}
	rec.DiskPath = path
	s.items[rec.ID] = rec
	s.order = append(s.order, rec.ID)
	if err := s.saveLocked(); err != nil {
		_ = os.Remove(path)
		delete(s.items, rec.ID)
		s.order = s.order[:len(s.order)-1]
		return nil, err
	}
	cp := *rec
	return &cp, nil
}

// CloneFor creates a new record for meta.Owner with the same content as the caller's
// available file srcID (used to place a user's file into a project workspace). The content
// is hard-linked when the filesystem allows it, otherwise copied; either way the new record
// is independent: deleting the source does not affect it.
//
// SECURITY: the source goes through the normal owner and availability checks, so only the
// caller's own, released content can be placed into a project (CWE-639, NIST SI-3).
func (s *AttachmentStore) CloneFor(srcOwner, srcID string, meta AttachmentMeta) (*Attachment, error) {
	src, rec, err := s.ContentPath(srcOwner, srcID)
	if err != nil {
		return nil, err
	}
	meta.ContentType, meta.State, meta.ScanStatus = rec.ContentType, attachmentState(rec), attachmentScan(rec)
	if meta.Filename == "" {
		meta.Filename = rec.Filename
	}
	return s.store(meta, rec.Size, rec.SHA256, func(dst string) error {
		if err := os.Link(src, dst); err == nil {
			return nil
		}
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		return out.Close()
	})
}

// UsedBytes returns the stored bytes owned by ownerKeyID (for upload quotas). Rejected
// files still count until deleted, so an owner cannot exceed quota by uploading malware.
func (s *AttachmentStore) UsedBytes(ownerKeyID string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncReadLocked()
	var n int64
	for _, rec := range s.items {
		if rec.OwnerKeyID == ownerKeyID {
			n += rec.Size
		}
	}
	return n
}

// UsedBytesWhere sums the sizes of records whose owner matches keep, in one pass.
func (s *AttachmentStore) UsedBytesWhere(keep func(owner string) bool) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncReadLocked()
	var n int64
	for _, rec := range s.items {
		if keep(rec.OwnerKeyID) {
			n += rec.Size
		}
	}
	return n
}

// PendingScans lists ids of quarantined files whose scan is pending or failed, so they
// can be queued (again) after a restart.
func (s *AttachmentStore) PendingScans() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncReadLocked()
	var out []string
	for _, id := range s.order {
		if rec := s.items[id]; rec != nil && rec.State == AttachmentQuarantined && (rec.ScanStatus == ScanPending || rec.ScanStatus == ScanError) {
			out = append(out, id)
		}
	}
	return out
}

// OpenForScan opens a quarantined file's content for the scanner (no owner check: the
// scanner is gateway-internal). The caller closes the file.
func (s *AttachmentStore) OpenForScan(id string) (*os.File, error) {
	if !attachmentIDPattern.MatchString(id) {
		return nil, os.ErrNotExist
	}
	s.mu.Lock()
	s.syncReadLocked()
	rec, ok := s.items[id]
	s.mu.Unlock()
	if !ok || rec.State != AttachmentQuarantined {
		return nil, os.ErrNotExist
	}
	return os.Open(filepath.Join(s.root, id))
}

// SetScanResult records a scan outcome. Clean releases the file; infected rejects it and
// deletes its content (metadata is kept for the owner and the audit trail); an error
// keeps it quarantined. A file deleted meanwhile is ignored.
//
// SECURITY: infected content is removed from disk at once so no later code path can
// serve it (NIST SI-3).
func (s *AttachmentStore) SetScanResult(id, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, herr := s.beginWriteLocked()
	if herr != nil {
		return herr
	}
	defer s.endWriteLocked(h)
	rec, ok := s.items[id]
	if !ok || rec.State != AttachmentQuarantined {
		return nil
	}
	rec.ScanStatus = status
	switch status {
	case ScanClean:
		rec.State = AttachmentAvailable
	case ScanInfected:
		rec.State = AttachmentRejected
		if err := os.Remove(filepath.Join(s.root, id)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return s.saveLocked()
}

func (s *AttachmentStore) List(ownerKeyID string) []Attachment {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncReadLocked()
	out := make([]Attachment, 0)
	now := time.Now()
	for _, id := range s.order {
		rec := s.items[id]
		if rec == nil || rec.OwnerKeyID != ownerKeyID || rec.expired(now) {
			continue
		}
		cp := *rec
		cp.DiskPath = ""
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAtUnix > out[j].CreatedAtUnix || (out[i].CreatedAtUnix == out[j].CreatedAtUnix && out[i].ID > out[j].ID)
	})
	return out
}

func (s *AttachmentStore) Get(ownerKeyID, id string) (*Attachment, error) {
	if !attachmentIDPattern.MatchString(id) {
		return nil, fmt.Errorf("invalid attachment id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncReadLocked()
	rec, ok := s.items[id]
	// SECURITY: an expired record is gone for its owner even before Sweep removes it, so
	// retention is enforced at read time, not only by the background sweep.
	if !ok || rec.OwnerKeyID != ownerKeyID || rec.expired(time.Now()) {
		return nil, os.ErrNotExist
	}
	cp := *rec
	cp.DiskPath = ""
	return &cp, nil
}

// expired reports whether the record's retention time has passed.
func (a *Attachment) expired(now time.Time) bool {
	return a.ExpiresAtUnix != 0 && now.Unix() >= a.ExpiresAtUnix
}

// ListArtifacts returns the caller's unexpired artifacts, newest first; jobID, when not
// empty, keeps only that job's artifacts.
func (s *AttachmentStore) ListArtifacts(ownerKeyID, jobID string) []Attachment {
	now := time.Now()
	out := make([]Attachment, 0)
	for _, a := range s.List(ownerKeyID) {
		if a.isArtifact() && !a.expired(now) && (jobID == "" || a.JobID == jobID) {
			out = append(out, a)
		}
	}
	return out
}

// Sweep deletes expired records and their content and returns how many it removed.
func (s *AttachmentStore) Sweep(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, herr := s.beginWriteLocked()
	if herr != nil {
		return 0
	}
	defer s.endWriteLocked(h)
	removed := 0
	order := s.order[:0]
	for _, id := range s.order {
		rec := s.items[id]
		if rec != nil && rec.expired(now) {
			if err := os.Remove(filepath.Join(s.root, id)); err != nil && !os.IsNotExist(err) {
				order = append(order, id) // keep the record; retry next sweep
				continue
			}
			delete(s.items, id)
			removed++
			continue
		}
		order = append(order, id)
	}
	s.order = order
	if removed > 0 {
		_ = s.saveLocked()
	}
	return removed
}

// OwnerStats counts the records of owner and their bytes (expired ones included until the
// sweep removes them, as for quotas).
func (s *AttachmentStore) OwnerStats(owner string) (count int, bytes int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncReadLocked()
	for _, rec := range s.items {
		if rec.OwnerKeyID == owner {
			count++
			bytes += rec.Size
		}
	}
	return count, bytes
}

// DeleteOwners deletes, in one pass and one index write, every record whose owner matches
// match. A record whose content cannot be removed is kept and counted in failed, so a
// later call can retry it; nothing is reported deleted that is still on disk.
//
// SECURITY: content files are removed, not only index entries (data minimization; NIST
// MP-6 intent for logical deletion). Used for project deletion and operator purges.
func (s *AttachmentStore) DeleteOwners(match func(owner string) bool) (deleted int, bytes int64, failed int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, herr := s.beginWriteLocked()
	if herr != nil {
		return 0, 0, 0
	}
	defer s.endWriteLocked(h)
	order := s.order[:0]
	for _, id := range s.order {
		rec := s.items[id]
		if rec == nil || !match(rec.OwnerKeyID) {
			order = append(order, id)
			continue
		}
		if err := os.Remove(filepath.Join(s.root, id)); err != nil && !os.IsNotExist(err) {
			order = append(order, id)
			failed++
			continue
		}
		delete(s.items, id)
		deleted++
		bytes += rec.Size
	}
	s.order = order
	if deleted > 0 {
		if err := s.saveLocked(); err != nil {
			log.Printf("attachments: index save after bulk delete failed: %v", err)
		}
	}
	return deleted, bytes, failed
}

// ContentPath returns the content file of the caller's attachment. It returns
// os.ErrNotExist for a missing or foreign id and ErrAttachmentNotReady for a file that is
// quarantined or rejected.
func (s *AttachmentStore) ContentPath(ownerKeyID, id string) (string, *Attachment, error) {
	rec, err := s.Get(ownerKeyID, id)
	if err != nil {
		return "", nil, err
	}
	if !rec.available() {
		return "", rec, ErrAttachmentNotReady
	}
	return filepath.Join(s.root, id), rec, nil
}

func (s *AttachmentStore) Delete(ownerKeyID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, herr := s.beginWriteLocked()
	if herr != nil {
		return herr
	}
	defer s.endWriteLocked(h)
	rec, ok := s.items[id]
	if !ok || rec.OwnerKeyID != ownerKeyID {
		return os.ErrNotExist
	}
	if err := os.Remove(filepath.Join(s.root, id)); err != nil && !os.IsNotExist(err) {
		return err
	}
	delete(s.items, id)
	if len(s.order) > 1 {
		order := s.order[:0]
		for _, existing := range s.order {
			if existing != id {
				order = append(order, existing)
			}
		}
		s.order = order
	} else {
		s.order = nil
	}
	return s.saveLocked()
}

func safeAttachmentFilename(raw string) (string, error) {
	raw = filepath.Base(strings.ReplaceAll(raw, "\\", "/"))
	if raw == "." || raw == "" || raw == ".." {
		return "", fmt.Errorf("invalid filename")
	}
	var b strings.Builder
	for _, r := range raw {
		// SECURITY: letters with a second canonical spelling are replaced, so stored names
		// have one spelling and later ZIP entry names cannot collide on macOS (CWE-176).
		if (unicode.IsLetter(r) && !normalizationAmbiguous(r)) || unicode.IsDigit(r) || r == ' ' || r == '-' || r == '_' || r == '.' || r == '(' || r == ')' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	name := strings.Trim(b.String(), " .")
	if name == "" || name == "." || name == ".." || len(name) > maxAttachmentFilenameBytes {
		return "", fmt.Errorf("invalid filename")
	}
	return name, nil
}

func validAttachmentPurpose(s string) bool {
	return len(s) <= 64 && regexpCaseless.MatchString(s)
}

var (
	attachmentIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	sessionIDPattern    = regexp.MustCompile(`^[A-Za-z0-9_-]{0,128}$`)
	regexpCaseless      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

func sha256HexBytes(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func contentDisposition(filename string) string {
	q := strings.NewReplacer(`\`, "", `"`, "")
	return `attachment; filename="` + q.Replace(filename) + `"`
}
