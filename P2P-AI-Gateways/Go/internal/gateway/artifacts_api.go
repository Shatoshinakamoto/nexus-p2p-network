// artifacts_api.go implements the artifact registry and ZIP exports (slice B of
// docs/features/files-workspaces-agents-mcp-design.md; user guide:
// docs/features/artifacts-and-exports.md).
//
// Artifacts are attachment-store records with source "generated" (a job's output,
// registered by gateway code through registerArtifact) or "export" (a ZIP the caller built
// from their own files with POST /v1/exports). They share the file store's ids, quotas,
// quarantine and hardened download path.
//
// Routes (all need a user API key):
//
//	GET         /v1/artifacts[?job_id=]       list the caller's artifacts
//	GET         /v1/artifacts/{id}            metadata
//	GET, HEAD   /v1/artifacts/{id}/download   content (Range, ETag), same headers as /v1/files
//	DELETE      /v1/artifacts/{id}            delete
//	GET         /v1/jobs/{job_id}/files       the caller's artifacts of one job
//	POST        /v1/exports                   build a ZIP artifact from file ids {file_ids, filename?}
//
// SECURITY controls:
//   - Object-level authorization on every id; foreign, expired and non-artifact ids are 404
//     (OWASP API1, CWE-639).
//   - ZIP entries come only from the caller's available file records, never from a
//     filesystem walk, so host paths, symlinks and other owners' files cannot enter. Entry
//     names are the stored sanitized display names (no separators, no "..", no drive or
//     UNC prefixes), de-duplicated case-insensitively, with Windows reserved names prefixed
//     (zip-slip on extraction, CWE-22).
//   - Each entry's bytes are re-hashed while zipping and must match the stored SHA-256, so
//     a file altered on disk is not exported (NIST SI-7).
//   - Entry count, total input bytes, per-key quota, one export per key and two exports
//     gateway-wide bound CPU and disk (CWE-400, CWE-770). Exports expire (default 7 days).
//   - Provenance (job, peer, model) is set from the gateway's own job state, never from
//     request bodies.
//
// Dependencies: Go standard library (archive/zip).
package gateway

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/uploads"
)

var (
	artifactPathRe = regexp.MustCompile(`^/v1/artifacts/([0-9a-f]{32})(/download)?$`)
	jobFilesPathRe = regexp.MustCompile(`^/v1/jobs/([A-Za-z0-9_-]{1,128})/files$`)
	jobIDParamRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

// exportManifestName is the checksum list added to every export ZIP. A user file with the
// same name is renamed, so the manifest cannot be spoofed by an entry.
const exportManifestName = "SHA256SUMS"

// handleArtifacts dispatches /v1/artifacts and /v1/jobs/{id}/files.
func (g *Gateway) handleArtifacts(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if g.AttachmentStore == nil {
		return newErr(503, "artifact store unavailable", "service_unavailable")
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	p := r.URL.Path
	if m := jobFilesPathRe.FindStringSubmatch(p); m != nil {
		if r.Method != http.MethodGet {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		return g.listArtifacts(w, k, m[1])
	}
	if p == "/v1/artifacts" {
		if r.Method != http.MethodGet {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		job := r.URL.Query().Get("job_id")
		if job != "" && !jobIDParamRe.MatchString(job) {
			return newErr(400, "invalid job_id", "invalid_request")
		}
		return g.listArtifacts(w, k, job)
	}
	m := artifactPathRe.FindStringSubmatch(p)
	if m == nil {
		return newErr(404, "not found", "not_found")
	}
	id, download := m[1], m[2] != ""
	switch {
	case download && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		return g.serveAttachment(w, r, k.ID, id, true)
	case !download && r.Method == http.MethodGet:
		rec, err := g.AttachmentStore.Get(k.ID, id)
		if err != nil || !rec.isArtifact() {
			return newErr(404, "artifact not found", "not_found")
		}
		return ok(w, artifactResponse(rec))
	case !download && r.Method == http.MethodDelete:
		rec, err := g.AttachmentStore.Get(k.ID, id)
		if err != nil || !rec.isArtifact() {
			return newErr(404, "artifact not found", "not_found")
		}
		if err := g.AttachmentStore.Delete(k.ID, id); err != nil {
			return newErr(404, "artifact not found", "not_found")
		}
		return ok(w, Map{"id": id, "object": "artifact.deleted", "deleted": true})
	default:
		return newErr(405, "method not allowed", "method_not_allowed")
	}
}

// listArtifacts writes the caller's artifacts, optionally of one job.
func (g *Gateway) listArtifacts(w http.ResponseWriter, k *APIKey, jobID string) *apiErr {
	items := g.AttachmentStore.ListArtifacts(k.ID, jobID)
	data := make([]Map, 0, len(items))
	for i := range items {
		data = append(data, artifactResponse(&items[i]))
	}
	return ok(w, Map{"object": "list", "data": data})
}

// artifactResponse is the client view of an artifact: the file view plus its object type,
// provenance and a download path.
func artifactResponse(a *Attachment) Map {
	m := attachmentResponse(a)
	m["object"] = "artifact"
	m["download_url"] = "/v1/artifacts/" + a.ID + "/download"
	if a.PeerID != "" {
		m["peer_id"] = a.PeerID
	}
	if a.ModelID != "" {
		m["model_id"] = a.ModelID
	}
	return m
}

// ArtifactInfo is what gateway code knows about a job output when registering it.
type ArtifactInfo struct {
	Owner, JobID, PeerID, ModelID, Filename string
	TTL                                     time.Duration // zero = GATEWAY_ARTIFACT_RETENTION_SEC (kept until deleted when that is 0)
	// MediaType is set only by media_jobs.go (ADR-062) for a PNG or WAV it has already checked by header, size and
	// signed mark (media_mark.go); the upload extension allow-list is then not consulted, because media outputs are
	// not uploads and WAV is not an upload type. Any other value is refused.
	MediaType string
}

// registerArtifact streams r into the store as a generated artifact. Callers are gateway
// code paths that already verified the job and its owner (for example a node's signed
// result); the content is still treated as untrusted.
//
// Returns the stored record, or an error wrapping uploads.ErrTooLarge, ErrQuota or ErrType.
//
// SECURITY: same type allow-list, size cap, quota and quarantine as uploads (CWE-434,
// CWE-770, NIST SI-3). The stream is capped at the max file size plus one byte, and the
// file is hashed while it is written.
func (g *Gateway) registerArtifact(info ArtifactInfo, r io.Reader) (*Attachment, error) {
	if g.uploads == nil || g.AttachmentStore == nil {
		return nil, errors.New("artifact store unavailable")
	}
	name, err := safeAttachmentFilename(info.Filename)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid filename", uploads.ErrInvalid)
	}
	media := info.MediaType != ""
	// SECURITY: the media path takes only its three fixed types, each with its own extension (CWE-434).
	if media && !((info.MediaType == "image/png" && strings.HasSuffix(name, ".png")) || (info.MediaType == "audio/wav" && strings.HasSuffix(name, ".wav")) || (info.MediaType == "image/gif" && strings.HasSuffix(name, ".gif"))) {
		return nil, fmt.Errorf("%w: media type not allowed", uploads.ErrType)
	}
	if !media && !g.uploads.policy.AllowsName(name) {
		return nil, fmt.Errorf("%w: extension not allowed", uploads.ErrType)
	}
	tmp, err := os.CreateTemp(g.uploads.dir, "artifact-*.tmp")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after AddFile renamed it
	h := sha256.New()
	limit := g.Cfg.UploadMaxFileBytes
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, limit+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	if n > limit {
		return nil, uploads.ErrTooLarge
	}
	head, err := readHead(tmpName)
	if err != nil {
		return nil, err
	}
	mediaType := info.MediaType
	if media {
		// The header is checked again on the stored bytes, so a caller mistake cannot store another type.
		if want := map[string]string{"image/png": "png", "audio/wav": "wav", "image/gif": "gif"}[mediaType]; mediaFormatOf(head) != want {
			return nil, fmt.Errorf("%w: media header mismatch", uploads.ErrType)
		}
	} else if mediaType, err = g.uploads.policy.CheckPath(name, head, tmpName); err != nil {
		return nil, err
	}
	if g.ownerUsedBytes(info.Owner)+n > g.Cfg.UploadOwnerQuotaBytes {
		return nil, uploads.ErrQuota
	}
	// A caller-given lifetime wins; otherwise the configured artifact retention applies.
	expires := retentionExpiry(g.Cfg.ArtifactRetentionSec)
	if info.TTL > 0 {
		expires = time.Now().Add(info.TTL).Unix()
	}
	state, scan := g.newFileMeta()
	rec, err := g.AttachmentStore.AddFile(AttachmentMeta{Owner: info.Owner, Filename: name, Purpose: "job_output",
		ContentType: mediaType, State: state, ScanStatus: scan, Source: SourceGenerated, JobID: info.JobID,
		PeerID: info.PeerID, ModelID: info.ModelID, ExpiresAtUnix: expires}, tmpName, n, hex.EncodeToString(h.Sum(nil)))
	if err != nil {
		return nil, err
	}
	if rec.State == AttachmentQuarantined {
		g.queueScan(rec.ID)
	}
	return rec, nil
}

// readHead returns up to the first 512 bytes of a file (what content sniffing reads).
func readHead(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, 512)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:n], nil
}

// handleExports serves POST /v1/exports.
func (g *Gateway) handleExports(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if g.uploads == nil || g.AttachmentStore == nil {
		return newErr(503, "exports unavailable", "service_unavailable")
	}
	if r.Method != http.MethodPost {
		return newErr(405, "method not allowed", "method_not_allowed")
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	if e := g.enforce(k); e != nil {
		return e
	}
	b, e := g.readBody(w, r)
	if e != nil {
		return e
	}
	ids, okList := strList(b["file_ids"], g.Cfg.ExportMaxFiles)
	if !okList || len(ids) == 0 {
		return newErr(400, fmt.Sprintf("file_ids must be 1..%d file ids", g.Cfg.ExportMaxFiles), "invalid_request")
	}
	name := "export.zip"
	if v, has := b["filename"]; has {
		s, isStr := v.(string)
		if !isStr {
			return newErr(400, "invalid filename", "invalid_request")
		}
		if name, _ = safeAttachmentFilename(s); name == "" {
			return newErr(400, "invalid filename", "invalid_request")
		}
		if !strings.EqualFold(path.Ext(name), ".zip") {
			name += ".zip"
		}
	}

	// Resolve every id first: all must be the caller's available files (CWE-639).
	recs := make([]*Attachment, 0, len(ids))
	paths := make([]string, 0, len(ids))
	seen := map[string]bool{}
	var total int64
	for _, id := range ids {
		if !fileIDRe.MatchString(id) || seen[id] {
			return newErr(400, "invalid or duplicate file id", "invalid_request")
		}
		seen[id] = true
		p, rec, err := g.AttachmentStore.ContentPath(k.ID, id)
		if errors.Is(err, ErrAttachmentNotReady) {
			return newErr(409, "a selected file is not available (quarantined or rejected)", "attachment_not_ready")
		}
		if err != nil {
			return newErr(404, "file not found", "not_found")
		}
		recs, paths = append(recs, rec), append(paths, p)
		total += rec.Size
	}
	if total > g.Cfg.UploadMaxFileBytes {
		return newErr(413, "selected files exceed the export size limit", "too_large")
	}
	return g.runExport(w, k, recs, paths, nil, name, total, "")
}

// runExport checks quota and capacity, builds the ZIP and stores it as an export artifact
// owned by the caller. names may be nil (flat names from the records). projectID, when set,
// is recorded in the audit log line.
func (g *Gateway) runExport(w http.ResponseWriter, k *APIKey, recs []*Attachment, paths, names []string, name string, total int64, projectID string) *apiErr {
	if total > g.Cfg.UploadMaxFileBytes {
		return newErr(413, "selected files exceed the export size limit", "too_large")
	}
	if g.ownerUsedBytes(k.ID)+total > g.Cfg.UploadOwnerQuotaBytes {
		e := newErr(429, "upload quota exceeded", "quota_exceeded")
		e.retry = 60
		return e
	}

	// SECURITY: one export per key, two gateway-wide (CWE-400).
	st := g.uploads
	st.exportMu.Lock()
	if st.exporting[k.ID] {
		st.exportMu.Unlock()
		e := newErr(429, "an export for this key is already running", "busy")
		e.retry = 5
		return e
	}
	st.exporting[k.ID] = true
	st.exportMu.Unlock()
	defer func() { st.exportMu.Lock(); delete(st.exporting, k.ID); st.exportMu.Unlock() }()
	select {
	case st.exportSlots <- struct{}{}:
		defer func() { <-st.exportSlots }()
	default:
		e := newErr(429, "export capacity busy", "busy")
		e.retry = 5
		return e
	}

	tmpName, size, sum, err := writeExportZip(st.dir, recs, paths, names)
	if err != nil {
		if errors.Is(err, errExportIntegrity) {
			log.Printf("exports: a selected file failed its integrity check; export refused (key %s)", k.ID)
			return newErr(409, "a selected file failed its integrity check", "integrity_error")
		}
		log.Printf("exports: building ZIP failed: %v", err)
		return newErr(500, "export failed", "internal")
	}
	defer os.Remove(tmpName)
	state, scan := g.newFileMeta()
	rec, err := g.AttachmentStore.AddFile(AttachmentMeta{Owner: k.ID, Filename: name, Purpose: "export",
		ContentType: "application/zip", State: state, ScanStatus: scan, Source: SourceExport,
		ExpiresAtUnix: time.Now().Add(time.Duration(g.Cfg.ExportTTLSec * float64(time.Second))).Unix()}, tmpName, size, sum)
	if err != nil {
		log.Printf("exports: storing ZIP failed: %v", err)
		return newErr(500, "export failed", "internal")
	}
	if rec.State == AttachmentQuarantined {
		g.queueScan(rec.ID)
	}
	// Audit: who exported how many files (ids only, never names, NIST AU-2/AU-3).
	if projectID != "" {
		log.Printf("exports: key %s exported %d file(s) of project %s as artifact %s", k.ID, len(recs), projectID, rec.ID)
	} else {
		log.Printf("exports: key %s exported %d file(s) as artifact %s", k.ID, len(recs), rec.ID)
	}
	resp := artifactResponse(rec)
	resp["entries"] = len(recs)
	send(w, 201, resp, nil)
	return nil
}

// errExportIntegrity reports a stored file whose bytes no longer match its SHA-256.
var errExportIntegrity = errors.New("stored file integrity check failed")

// compressedTypes are stored without deflate (already compressed; deflate only costs CPU).
var compressedTypes = map[string]bool{"image/png": true, "image/jpeg": true, "image/gif": true,
	"image/webp": true, "application/zip": true, "application/pdf": true}

// writeExportZip writes the files into a new ZIP in dir and returns its temp path, size and
// SHA-256. names gives each entry's name (already validated: relative, "/" separators, no
// ".."); nil derives flat names from the records (exportEntryNames). The caller removes the
// temp file (or moves it into the store).
func writeExportZip(dir string, recs []*Attachment, paths []string, names []string) (string, int64, string, error) {
	f, err := os.CreateTemp(dir, "export-*.tmp") // 0600
	if err != nil {
		return "", 0, "", err
	}
	tmpName := f.Name()
	fail := func(err error) (string, int64, string, error) {
		f.Close()
		os.Remove(tmpName)
		return "", 0, "", err
	}
	h := sha256.New()
	counter := &countWriter{}
	zw := zip.NewWriter(io.MultiWriter(f, h, counter))
	if names == nil {
		names = exportEntryNames(recs)
	}
	manifest := exportManifestName
	taken := make(map[string]bool, len(names))
	for _, n := range names {
		// SECURITY: compared as case-insensitive file systems compare names, so no entry can
		// overwrite the manifest on extraction (CWE-178).
		taken[portableFoldKey(n)] = true
	}
	for i := 2; taken[portableFoldKey(manifest)]; i++ {
		manifest = exportManifestName + " (" + strconv.Itoa(i) + ")"
	}
	var sums strings.Builder
	for i, rec := range recs {
		method := zip.Deflate
		if compressedTypes[rec.ContentType] {
			method = zip.Store
		}
		hdr := &zip.FileHeader{Name: names[i], Method: method, Modified: time.Unix(rec.CreatedAtUnix, 0).UTC()}
		hdr.SetMode(0o644) // regular file only: no symlink, device or executable bits
		ew, err := zw.CreateHeader(hdr)
		if err != nil {
			return fail(err)
		}
		src, err := os.Open(paths[i])
		if err != nil {
			return fail(err)
		}
		eh := sha256.New()
		n, err := io.Copy(io.MultiWriter(ew, eh), io.LimitReader(src, rec.Size+1))
		src.Close()
		if err != nil {
			return fail(err)
		}
		// SECURITY: re-verify the stored bytes against the recorded digest (NIST SI-7).
		if n != rec.Size || hex.EncodeToString(eh.Sum(nil)) != rec.SHA256 {
			return fail(errExportIntegrity)
		}
		sums.WriteString(rec.SHA256 + "  " + names[i] + "\n")
	}
	mh := &zip.FileHeader{Name: manifest, Method: zip.Deflate, Modified: time.Now().UTC()}
	mh.SetMode(0o644)
	mw, err := zw.CreateHeader(mh)
	if err != nil {
		return fail(err)
	}
	if _, err := io.WriteString(mw, sums.String()); err != nil {
		return fail(err)
	}
	if err := zw.Close(); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmpName)
		return "", 0, "", err
	}
	return tmpName, counter.n, hex.EncodeToString(h.Sum(nil)), nil
}

// countWriter counts bytes written.
type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

// exportEntryNames returns one unique ZIP entry name per record.
//
// SECURITY: names are the stored sanitized filenames (letters, digits, space, - _ . ( ),
// no separators), so no entry can contain a path, ".." or a drive prefix (CWE-22). Letters
// with a second canonical spelling are replaced (normalizationAmbiguous), names are made
// unique under portableFoldKey, so extraction on Windows or macOS cannot overwrite one
// entry with another (CWE-178), and Windows device names, judged by the text before the
// first dot as Windows does, get a "_" prefix (CWE-67). The manifest name is reserved.
func exportEntryNames(recs []*Attachment) []string {
	used := map[string]bool{portableFoldKey(exportManifestName): true}
	out := make([]string, len(recs))
	for i, rec := range recs {
		// SECURITY: records stored before this check may still hold ambiguous letters.
		name := strings.Map(func(r rune) rune {
			if normalizationAmbiguous(r) {
				return '_'
			}
			return r
		}, rec.Filename)
		if name == "" {
			name = "file"
		}
		if isWindowsDeviceName(name) {
			name = "_" + name
		}
		ext := path.Ext(name)
		base := strings.TrimSuffix(name, ext)
		candidate := base + ext
		for n := 2; used[portableFoldKey(candidate)]; n++ {
			candidate = base + " (" + strconv.Itoa(n) + ")" + ext
		}
		used[portableFoldKey(candidate)] = true
		out[i] = candidate
	}
	return out
}
