// attachments_api.go implements the first Gateway attachment lifecycle slice.
//
// This is deliberately only the public attachment API. Gateway-to-node transfer,
// workspace archive generation and persistent project memory are later slices
// that will build on these OpenAI-compatible file objects.
package gateway

import (
	"errors"
	"log"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var fileIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

func fileContentRe(fileID string) string {
	return "/v1/files/" + fileID + "/content"
}

func (g *Gateway) files(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if g.AttachmentStore == nil {
		return newErr(503, "attachment store unavailable", "service_unavailable")
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/files":
		return g.listFiles(w, r, ip)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/files":
		return g.uploadFile(w, r, ip)
	case r.Method == http.MethodGet && fileIDRe.MatchString(strings.TrimPrefix(r.URL.Path, "/v1/files/")):
		id := strings.TrimPrefix(r.URL.Path, "/v1/files/")
		return g.getFile(w, r, ip, id)
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.HasPrefix(r.URL.Path, "/v1/files/") && strings.HasSuffix(r.URL.Path, "/content"):
		id := strings.TrimPrefix(r.URL.Path, "/v1/files/")
		id = strings.TrimSuffix(id, "/content")
		return g.downloadFile(w, r, ip, id)
	case r.Method == http.MethodDelete && fileIDRe.MatchString(strings.TrimPrefix(r.URL.Path, "/v1/files/")):
		id := strings.TrimPrefix(r.URL.Path, "/v1/files/")
		return g.deleteFile(w, r, ip, id)
	default:
		return newErr(405, "method not allowed", "method_not_allowed")
	}
}

func (g *Gateway) listFiles(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			return newErr(400, "invalid limit", "invalid_request")
		}
		limit = n
	}
	items := g.AttachmentStore.List(k.ID)
	for i := range items {
		items[i].DiskPath = ""
	}
	// Newest first; random IDs cannot encode creation order.
	sort.Slice(items, func(i, j int) bool { return items[i].CreatedAtUnix > items[j].CreatedAtUnix })
	if len(items) > limit {
		items = items[:limit]
	}
	data := make([]Map, 0, len(items))
	for i := range items {
		data = append(data, attachmentResponse(&items[i]))
	}
	return ok(w, Map{"object": "list", "data": data})
}

func (g *Gateway) uploadFile(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	enforce := g.enforce(k)
	if enforce != nil {
		return enforce
	}
	if g.uploads == nil {
		return newErr(503, "attachment store unavailable", "service_unavailable")
	}
	release, e := g.uploads.files.take(r.Context(), k)
	if e != nil {
		return e
	}
	defer release()
	// The server's read timeout runs since the request began; waiting for a turn must not use it up.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(fileUploadTime))
	// SECURITY: bound the total request body, not only the decoded file. Extra form
	// fields and multipart framing cannot enlarge the read beyond this budget.
	r.Body = http.MaxBytesReader(w, r.Body, g.Cfg.MaxAttachmentBytes+1024*1024)
	form, e := readFileForm(r, g.uploads.dir, g.Cfg.MaxAttachmentBytes)
	if e != nil {
		return e
	}
	// SECURITY: whatever happens below, no copy of the upload stays behind (CWE-459). Nothing is left to remove
	// after AddFile moved the file into the store.
	defer os.Remove(form.path)
	purpose := strings.TrimSpace(form.purpose)
	if purpose == "" {
		purpose = "chat_input"
	}
	sessionID := strings.TrimSpace(form.sessionID)
	// SECURITY: only allowlist a small character set for identifiers to prevent field
	// injection and later path-as-contract mismatches (OWASP API validation).
	if sessionID != "" && !sessionIDPattern.MatchString(sessionID) {
		return newErr(400, "invalid session_id", "invalid_request")
	}
	name, err := safeAttachmentFilename(form.filename)
	if err != nil {
		return newErr(400, "invalid filename", "invalid_request")
	}
	// SECURITY: same extension + content-sniffing allow-list as upload sessions (CWE-434).
	mediaType, err := g.uploads.policy.CheckPath(name, form.head, form.path)
	if err != nil {
		// SECURITY: fixed reason and extension only, quoted (CWE-117, CWE-532).
		log.Printf("files: upload by key %s refused: %q", k.ID, err.Error())
		return newErr(415, "file type not allowed", "unsupported_media_type")
	}
	// SECURITY: simple uploads count against the same per-key storage quota (CWE-770).
	if g.ownerUsedBytes(k.ID)+form.size > g.Cfg.UploadOwnerQuotaBytes {
		e := newErr(429, "upload quota exceeded", "quota_exceeded")
		e.retry = 60
		return e
	}
	state, scan := g.newFileMeta()
	rec, err := g.AttachmentStore.AddFile(AttachmentMeta{Owner: k.ID, Filename: name, Purpose: purpose,
		SessionID: sessionID, ContentType: mediaType, State: state, ScanStatus: scan, Source: "upload",
		// SECURITY: uploads expire under the configured retention (data minimization).
		ExpiresAtUnix: retentionExpiry(g.Cfg.FileRetentionSec)}, form.path, form.size, form.sha256)
	if err != nil {
		return newErr(400, "unable to store attachment", "invalid_request")
	}
	if rec.State == AttachmentQuarantined {
		g.queueScan(rec.ID)
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	return g.fileCreated(w, rec)
}

func (g *Gateway) fileCreated(w http.ResponseWriter, rec *Attachment) *apiErr {
	cp := *rec
	cp.DiskPath = ""
	send(w, 201, attachmentResponse(&cp), map[string]string{
		"Content-Type": "application/json",
	})
	return nil
}

func (g *Gateway) getFile(w http.ResponseWriter, r *http.Request, ip string, id string) *apiErr {
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	rec, err := g.AttachmentStore.Get(k.ID, id)
	if err != nil {
		// SECURITY: callers cannot distinguish missing metadata from another user's
		// metadata (BOLA/IDOR protection, CWE-639).
		return newErr(404, "attachment not found", "not_found")
	}
	return ok(w, attachmentResponse(rec))
}

// downloadFile serves an attachment's original bytes (GET and HEAD), with Range,
// If-Range, If-None-Match and If-Modified-Since handled by http.ServeContent.
//
// SECURITY:
//   - Owner check in the store; a foreign id is 404 (CWE-639).
//   - Quarantined and rejected files are refused with 409 (NIST SI-3).
//   - Always Content-Disposition: attachment, nosniff, frame-deny and a sandboxing CSP, so
//     an uploaded file can never run as a page in the gateway's origin (CWE-79).
//   - The ETag is the content SHA-256, so clients can verify what they resumed.
func (g *Gateway) downloadFile(w http.ResponseWriter, r *http.Request, ip string, id string) *apiErr {
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	return g.serveAttachment(w, r, k.ID, id, false)
}

// serveAttachment streams file id of owner (an API key id, or a project's record owner after
// the caller's project role was checked). artifactOnly restricts it to artifacts (job
// outputs and exports), for the /v1/artifacts routes.
func (g *Gateway) serveAttachment(w http.ResponseWriter, r *http.Request, owner, id string, artifactOnly bool) *apiErr {
	path, rec, err := g.AttachmentStore.ContentPath(owner, id)
	if rec != nil && artifactOnly && !rec.isArtifact() {
		return newErr(404, "artifact not found", "not_found")
	}
	if errors.Is(err, ErrAttachmentNotReady) {
		return newErr(409, "attachment not available (quarantined or rejected)", "attachment_not_ready")
	}
	if err != nil {
		return newErr(404, "attachment not found", "not_found")
	}
	f, err := os.Open(path)
	if err != nil {
		return newErr(404, "attachment not found", "not_found")
	}
	defer f.Close()
	ct := rec.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("Content-Disposition", contentDisposition(rec.Filename))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "private, no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	if rec.SHA256 != "" {
		h.Set("ETag", `"`+rec.SHA256+`"`)
		h.Set("X-Content-SHA256", rec.SHA256)
	}
	// ServeContent writes the status and body itself (200, 206, 304, 412 or 416).
	http.ServeContent(w, r, "", time.Unix(rec.CreatedAtUnix, 0), f)
	return nil
}

func (g *Gateway) deleteFile(w http.ResponseWriter, r *http.Request, ip string, id string) *apiErr {
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	if err := g.AttachmentStore.Delete(k.ID, id); err != nil {
		return newErr(404, "attachment not found", "not_found")
	}
	return ok(w, Map{"id": id, "object": "file.deleted", "deleted": true})
}

func attachmentResponse(a *Attachment) Map {
	cp := *a
	cp.DiskPath = ""
	m := Map{
		"id":           cp.ID,
		"object":       "file",
		"bytes":        cp.Size,
		"created_at":   cp.CreatedAtUnix,
		"filename":     cp.Filename,
		"purpose":      cp.Purpose,
		"mime_type":    cp.ContentType,
		"sha256":       cp.SHA256,
		"session_id":   cp.SessionID,
		"workspace_id": cp.WorkspaceID,
		"state":        attachmentState(&cp),
		"scan_status":  attachmentScan(&cp),
		"source":       attachmentSource(&cp),
	}
	if cp.JobID != "" {
		m["job_id"] = cp.JobID
	}
	if cp.ExpiresAtUnix != 0 {
		m["expires_at"] = cp.ExpiresAtUnix
	}
	return m
}

// attachments.go owns SHA-256 helper.

// attachmentState reports a record's state; legacy records without one are available.
func attachmentState(a *Attachment) string {
	if a.State == "" {
		return AttachmentAvailable
	}
	return a.State
}

// attachmentScan reports a record's scan status; legacy records were never scanned.
func attachmentScan(a *Attachment) string {
	if a.ScanStatus == "" {
		return ScanNotScanned
	}
	return a.ScanStatus
}

// attachmentSource reports how a record arrived; legacy records were direct uploads.
func attachmentSource(a *Attachment) string {
	if a.Source == "" {
		return "upload"
	}
	return a.Source
}
