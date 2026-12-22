// uploads_api.go exposes resumable upload sessions (internal/uploads) on the public API and
// runs the optional malware-scan queue that releases files from quarantine.
//
// Routes (docs/features/upload-sessions.md, docs/GO_FILE_AGENT_HERMES_API.md section 4):
//
//	POST   /v1/uploads                   create a session {filename, bytes, sha256, purpose?, session_id?}
//	GET    /v1/uploads/{id}              inspect received parts and expiry
//	PUT    /v1/uploads/{id}/parts/{n}    upload part n (raw body, header X-Content-SHA256)
//	POST   /v1/uploads/{id}/complete     verify size, SHA-256 and type; create the file record
//	DELETE /v1/uploads/{id}              abort and reclaim staged data
//
// Trust boundary: every request carries a user API key. The key id is the owner of every
// session and file; ids, numbers, digests and names in the request are untrusted.
//
// SECURITY controls:
//   - Authentication on every route and object-level authorization in the manager; a
//     foreign id is 404 like a missing one (OWASP API1, CWE-639).
//   - Per-key rate limits and monthly quota checks (g.enforce) on create and complete; part
//     uploads are bounded by the session layout and the per-IP limiter (see putUploadPart).
//   - Part bodies are capped with http.MaxBytesReader at the exact expected size
//     (CWE-400, CWE-770); JSON bodies use the normal MaxBodyBytes cap.
//   - Errors are fixed strings; no paths or OS errors reach clients (CWE-209).
//   - Quarantine: with GATEWAY_SCAN_CLAMD_ADDR set, files are stored quarantined and only
//     released after a clean verdict; scanner failure keeps them quarantined (NIST SI-3).
//   - Audit: security-relevant events (completion, rejection, scan verdicts) are logged
//     with ids only, never file names or content (NIST AU-2, AU-3; CWE-532).
//
// Dependencies: Go standard library and the internal uploads package.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/uploads"
)

// uploadPathRe matches /v1/uploads/{id}[/complete | /parts/{n}].
var uploadPathRe = regexp.MustCompile(`^/v1/uploads/([0-9a-f]{32})(?:/(complete)|/parts/([0-9]{1,5}))?$`)

// uploadState holds the upload manager, file-type policy and scan queue.
type uploadState struct {
	mgr     *uploads.Manager
	policy  *uploads.Policy
	scanner uploads.Scanner
	queue   chan string // attachment ids awaiting a scan
	dir     string      // staging directory (same filesystem as the attachment store)
	// exportSlots bounds concurrent ZIP exports gateway-wide; exporting marks keys with an
	// export in progress (one per key). Both guard CPU and disk (CWE-400).
	exportSlots chan struct{}
	exportMu    sync.Mutex
	exporting   map[string]bool
	// files bounds the one-request uploads in progress (POST /v1/files, file_upload.go).
	files *fileSlots
	// workers counts the sweep loop and scan workers, so Close can wait until none of them
	// writes to the stores any more.
	workers sync.WaitGroup
}

// initUploads builds the upload manager next to the attachment store and starts the
// expiry sweeper and scan workers. Any error makes the gateway refuse to start.
func (g *Gateway) initUploads() error {
	policy, err := uploads.NewPolicy(g.Cfg.UploadAllowedExtensions)
	if err != nil {
		return err
	}
	dir := g.Cfg.UploadDir
	if dir == "" {
		// Same filesystem as the attachment store, so finalization is an atomic rename.
		dir = filepath.Join(g.Cfg.AttachmentDir, "staging")
	}
	if !filepath.IsAbs(dir) {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return err
		}
		dir = abs
	}
	projects, err := NewProjectStore(filepath.Join(g.Cfg.WorkspaceDir, "projects"))
	if err != nil {
		return fmt.Errorf("project store: %w", err)
	}
	g.projects = projects
	open := uploads.NewManager
	if g.Cfg.UploadShared {
		// PRC-A-02 / PRC-B-09: on a shared volume the orphan cleanup waits for the deployment-wide lock
		// (UseSharedState -> useSharedFiles -> EnableShared), so another replica's work is not deleted.
		open = uploads.OpenManager
	}
	mgr, err := open(dir, g.Cfg.UploadLimits(), policy, g.ownerUsedBytes)
	if err != nil {
		return err
	}
	st := &uploadState{mgr: mgr, policy: policy, dir: dir, exportSlots: make(chan struct{}, 2), exporting: map[string]bool{},
		files: newFileSlots(g.Cfg.MaxAttachmentBytes, g.Cfg.UploadStagingQuotaBytes)}
	if g.Cfg.ScanClamdAddr != "" {
		c, err := uploads.NewClamd(g.Cfg.ScanClamdAddr, 2*time.Minute)
		if err != nil {
			return err
		}
		st.scanner = c
	}
	g.uploads = st
	st.workers.Add(1)
	go func() {
		defer st.workers.Done()
		g.uploadSweepLoop()
	}()
	if st.scanner != nil {
		st.queue = make(chan string, 1024)
		for i := 0; i < 2; i++ {
			st.workers.Add(1)
			go func() {
				defer st.workers.Done()
				g.scanWorker()
			}()
		}
		// Files left pending (or failed) before a restart are scanned again.
		for _, id := range g.AttachmentStore.PendingScans() {
			g.queueScan(id)
		}
	}
	return nil
}

// ownerUsedBytes is the storage charged to an API key: its own files plus the workspace
// files of every project it owns (whoever committed them).
//
// SECURITY: project workspaces cannot be used to escape the per-key quota (CWE-770).
func (g *Gateway) ownerUsedBytes(owner string) int64 {
	if g.AttachmentStore == nil {
		return 0
	}
	owners := map[string]bool{owner: true}
	if g.projects != nil {
		for _, id := range g.projects.OwnerProjects(owner) {
			owners[projectOwnerPrefix+id] = true
		}
	}
	return g.AttachmentStore.UsedBytesWhere(func(o string) bool { return owners[o] })
}

// uploadSweepLoop reclaims expired upload sessions once a minute until the gateway stops, and every half hour the
// files that a stopped write left in the staging folder.
func (g *Gateway) uploadSweepLoop() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for minutes := 1; ; minutes++ {
		select {
		case <-g.stop:
			return
		case <-t.C:
			if n := g.uploads.mgr.Sweep(); n > 0 {
				log.Printf("uploads: reclaimed %d expired upload session(s)", n)
			}
			if n := g.AttachmentStore.Sweep(time.Now()); n > 0 {
				log.Printf("uploads: deleted %d expired file(s)", n)
			}
			if minutes%30 == 0 {
				if n := g.uploads.mgr.SweepTemp(); n > 0 {
					log.Printf("uploads: deleted %d half-written file(s) from the staging folder", n)
				}
			}
		}
	}
}

// retentionExpiry returns the expiry (Unix seconds) for a record kept for sec seconds from
// now, or 0 when retention is off.
func retentionExpiry(sec float64) int64 {
	if sec <= 0 {
		return 0
	}
	return time.Now().Add(time.Duration(sec) * time.Second).Unix()
}

// newFileMeta returns the state and scan status a newly stored file starts with.
func (g *Gateway) newFileMeta() (state, scan string) {
	if g.uploads != nil && g.uploads.scanner != nil {
		return AttachmentQuarantined, ScanPending
	}
	return AttachmentAvailable, ScanNotScanned
}

// queueScan schedules a scan without blocking the request. A full queue leaves the file
// pending; it is picked up again at the next restart (it never becomes available).
func (g *Gateway) queueScan(id string) {
	if g.uploads == nil || g.uploads.queue == nil {
		return
	}
	select {
	case g.uploads.queue <- id:
	default:
		log.Printf("uploads: scan queue full; file %s stays quarantined until restart", id)
	}
}

// scanWorker scans queued files and records verdicts.
func (g *Gateway) scanWorker() {
	for {
		select {
		case <-g.stop:
			return
		case id := <-g.uploads.queue:
			g.scanOne(id)
		}
	}
}

// scanOne scans one quarantined file. Errors keep it quarantined (fail closed).
func (g *Gateway) scanOne(id string) {
	f, err := g.AttachmentStore.OpenForScan(id)
	if err != nil {
		return // deleted or no longer quarantined
	}
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
	}()
	// A scan in progress ends when the gateway stops, so Close does not wait for clamd.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-g.stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	v, sig, err := g.uploads.scanner.Scan(ctx, f)
	// SECURITY: close the file before recording the result: an infected file's content is
	// deleted then, and Windows cannot delete a file that is still open, so it would stay on
	// disk (found by the Windows run of the gateway tests; CWE-459).
	_ = f.Close()
	closed = true
	status := ScanError
	switch {
	case err != nil && ctx.Err() != nil:
		return // stopping: the file stays pending and is scanned again at the next start
	case err != nil:
		log.Printf("uploads: scan of file %s failed; it stays quarantined", id)
	case v == uploads.VerdictClean:
		status = ScanClean
	case v == uploads.VerdictInfected:
		status = ScanInfected
		// SECURITY: audit event; sig is sanitized and bounded by the clamd client (CWE-117).
		log.Printf("uploads: file %s rejected by malware scan (signature %q); content deleted", id, sig)
	}
	if err := g.AttachmentStore.SetScanResult(id, status); err != nil {
		log.Printf("uploads: recording scan result for file %s failed", id)
	}
}

// handleUploads dispatches /v1/uploads routes.
func (g *Gateway) handleUploads(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if g.uploads == nil || g.AttachmentStore == nil {
		return newErr(503, "uploads unavailable", "service_unavailable")
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	if r.URL.Path == "/v1/uploads" {
		if r.Method != http.MethodPost {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		return g.createUpload(w, r, k)
	}
	m := uploadPathRe.FindStringSubmatch(r.URL.Path)
	if m == nil {
		return newErr(404, "not found", "not_found")
	}
	id, complete, part := m[1], m[2] != "", m[3]
	switch {
	case part != "" && r.Method == http.MethodPut:
		n, err := strconv.Atoi(part)
		if err != nil {
			return newErr(400, "invalid part number", "invalid_request")
		}
		return g.putUploadPart(w, r, k, id, n)
	case complete && r.Method == http.MethodPost:
		return g.completeUpload(w, k, id)
	case !complete && part == "" && r.Method == http.MethodGet:
		s, err := g.uploads.mgr.Get(k.ID, id)
		if err != nil {
			return uploadErr(err)
		}
		return ok(w, uploadResponse(s))
	case !complete && part == "" && r.Method == http.MethodDelete:
		if err := g.uploads.mgr.Abort(k.ID, id); err != nil {
			return uploadErr(err)
		}
		return ok(w, Map{"id": id, "object": "upload.deleted", "deleted": true})
	default:
		return newErr(405, "method not allowed", "method_not_allowed")
	}
}

// createUpload validates the JSON request and opens a session.
func (g *Gateway) createUpload(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	if e := g.enforce(k); e != nil {
		return e
	}
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	rawName, _ := b["filename"].(string)
	// SECURITY: the display name is reduced to a safe character set; it is metadata only and
	// never a path (CWE-22).
	name, err := safeAttachmentFilename(rawName)
	if err != nil {
		return newErr(400, "invalid filename", "invalid_request")
	}
	size, isNum := b["bytes"].(float64)
	if !isNum || size != float64(int64(size)) {
		return newErr(400, "bytes must be an integer", "invalid_request")
	}
	sha, _ := b["sha256"].(string)
	sha = strings.ToLower(strings.TrimSpace(sha))
	purpose, _ := b["purpose"].(string)
	if purpose = strings.TrimSpace(purpose); purpose == "" {
		purpose = "chat_input"
	}
	if !validAttachmentPurpose(purpose) {
		return newErr(400, "invalid purpose", "invalid_request")
	}
	sessionID, _ := b["session_id"].(string)
	if !sessionIDPattern.MatchString(sessionID) {
		return newErr(400, "invalid session_id", "invalid_request")
	}
	s, err := g.uploads.mgr.Create(uploads.CreateRequest{OwnerID: k.ID, Filename: name, Purpose: purpose,
		SessionID: sessionID, Size: int64(size), SHA256: sha})
	if err != nil {
		return uploadErr(err)
	}
	send(w, 201, uploadResponse(s), nil)
	return nil
}

// putUploadPart streams one part. The body must be exactly the expected part size.
//
// SECURITY: parts are not charged to the per-key request rate (a 1 GiB file is 128 parts
// at the default size); they are bounded instead by the session itself (part count, exact
// part size, conflicting-retry refusal), the pre-auth per-IP limiter, and the rate-limited
// create and complete calls (CWE-770).
func (g *Gateway) putUploadPart(w http.ResponseWriter, r *http.Request, k *APIKey, id string, n int) *apiErr {
	s, err := g.uploads.mgr.Get(k.ID, id)
	if err != nil {
		return uploadErr(err)
	}
	if n < 1 || n > s.PartCount {
		return newErr(400, "part number out of range", "invalid_request")
	}
	want := s.ExpectedPartSize(n)
	// SECURITY: refuse a declared length that cannot be right before reading anything, and
	// cap the streamed body at the exact size either way (CWE-400).
	if r.ContentLength > want {
		return newErr(413, "part too large", "too_large")
	}
	if r.ContentLength >= 0 && r.ContentLength < want {
		return newErr(400, fmt.Sprintf("part %d must be exactly %d bytes", n, want), "invalid_request")
	}
	r.Body = http.MaxBytesReader(w, r.Body, want)
	sha := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Content-SHA256")))
	s, err = g.uploads.mgr.PutPart(k.ID, id, n, r.Body, sha)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return newErr(413, "part too large", "too_large")
		}
		return uploadErr(err)
	}
	return ok(w, uploadResponse(s))
}

// completeUpload verifies the session and stores the file in the attachment store.
func (g *Gateway) completeUpload(w http.ResponseWriter, k *APIKey, id string) *apiErr {
	if e := g.enforce(k); e != nil {
		return e
	}
	state, scan := g.newFileMeta()
	s, err := g.uploads.mgr.Complete(k.ID, id, func(a uploads.Assembled) (string, error) {
		rec, err := g.AttachmentStore.AddFile(AttachmentMeta{Owner: a.Session.OwnerID, Filename: a.Session.Filename,
			Purpose: a.Session.Purpose, SessionID: a.Session.SessionID, ContentType: a.MediaType,
			State: state, ScanStatus: scan, Source: "upload_session",
			// SECURITY: uploads expire under the configured retention (data minimization).
			ExpiresAtUnix: retentionExpiry(g.Cfg.FileRetentionSec)}, a.Path, a.Size, a.SHA256)
		if err != nil {
			return "", err
		}
		return rec.ID, nil
	})
	if err != nil {
		if errors.Is(err, uploads.ErrChecksum) || errors.Is(err, uploads.ErrType) {
			// SECURITY: the reason is a fixed phrase plus the extension, quoted (CWE-117); never
			// the file name or content (CWE-532).
			log.Printf("uploads: session %s rejected at completion (%s: %q)", id, uploadErr(err).code, err.Error())
		}
		return uploadErr(err)
	}
	rec, err := g.AttachmentStore.Get(k.ID, s.FileID)
	if err != nil {
		// The file was deleted after an earlier completion; the session still says completed.
		return newErr(404, "file not found", "not_found")
	}
	if rec.State == AttachmentQuarantined && rec.ScanStatus == ScanPending {
		g.queueScan(rec.ID)
	}
	resp := uploadResponse(s)
	resp["file"] = attachmentResponse(rec)
	return ok(w, resp)
}

// uploadErr maps manager errors to fixed client responses (no internal detail, CWE-209).
func uploadErr(err error) *apiErr {
	switch {
	case errors.Is(err, uploads.ErrNotFound):
		return newErr(404, "upload session not found", "not_found")
	case errors.Is(err, uploads.ErrTooLarge):
		return newErr(413, "upload too large", "too_large")
	case errors.Is(err, uploads.ErrQuota):
		e := newErr(429, "upload quota exceeded", "quota_exceeded")
		e.retry = 60
		return e
	case errors.Is(err, uploads.ErrType):
		return newErr(415, "file type not allowed", "unsupported_media_type")
	case errors.Is(err, uploads.ErrChecksum):
		return newErr(422, "checksum mismatch", "checksum_mismatch")
	case errors.Is(err, uploads.ErrIncomplete):
		return newErr(409, "upload incomplete", "upload_incomplete")
	case errors.Is(err, uploads.ErrConflict):
		return newErr(409, "upload conflict", "conflict")
	case errors.Is(err, uploads.ErrBusy):
		e := newErr(409, "upload session busy", "busy")
		e.retry = 1
		return e
	case errors.Is(err, uploads.ErrInvalid):
		return newErr(400, "invalid upload request", "invalid_request")
	default:
		log.Printf("uploads: internal error: %v", err) // server log only
		return newErr(500, "upload failed", "internal")
	}
}

// uploadResponse builds the client view of a session. It lists received part numbers and
// digests but never the owner id or any staging path.
func uploadResponse(s *uploads.Session) Map {
	parts := make([]Map, 0, len(s.Parts))
	for n := 1; n <= s.PartCount; n++ {
		if p, has := s.Parts[n]; has {
			parts = append(parts, Map{"part": n, "bytes": p.Size, "sha256": p.SHA256})
		}
	}
	out := Map{
		"id": s.ID, "object": "upload", "filename": s.Filename, "purpose": s.Purpose,
		"bytes": s.Size, "sha256": s.SHA256, "part_size": s.PartSize, "part_count": s.PartCount,
		"parts": parts, "bytes_received": s.ReceivedBytes(), "status": string(s.State),
		"created_at": s.CreatedAt, "expires_at": s.ExpiresAt,
	}
	if s.SessionID != "" {
		out["session_id"] = s.SessionID
	}
	if s.FileID != "" {
		out["file_id"] = s.FileID
	}
	if s.Error != "" {
		out["error"] = s.Error
	}
	return out
}
