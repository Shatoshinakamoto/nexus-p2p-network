package gateway

// train_files.go -- the files of the training board (train_board.go, row LTS-6; feature page
// docs/features/training-board.md): training data sealed to one provider, and the adapter and replay receipt that come
// back. Files pass through the board so that two machines behind home routers can work together.
//
// Inputs / trust boundaries: request bodies of the two parties of a job (untrusted).
// Outputs: files named by a content id in the board's own folder, served to the same two parties.
//
// Security controls:
//   - Nothing readable (CWE-200, CWE-311): a package is accepted only when its signed header says that the requester
//     sealed it to the data key of exactly this claim, and its length is exactly what the header implies, so no plain
//     data can hide behind it. The board has no key that opens it.
//   - Integrity (CWE-345, NIST SI-7): an adapter or receipt is stored only when its SHA-256 is the content id that the
//     provider's signed result names.
//   - Access (CWE-639, NIST AC-3): upload by the party that owes the file, download by the two parties; others get 404.
//   - Bounds (CWE-400, CWE-770): size cap per file, a quota that counts running uploads, four uploads at a time, and
//     a deadline that grows with the size.
//   - Short life (CWE-459, NIST SI-12): a package goes when its job has a result, at the latest after three days;
//     adapters and receipts go after thirty days.
//   - Paths (CWE-22, CWE-59, CWE-377): content ids and random temporary names only, owner-only files, never a link.
//
// Dependencies: Go standard library; sharepkg (package header reader); the accounts package (owner-only files).

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/replacefile"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	trainPackage = "package"
	trainAdapter = "adapter"
	trainReceipt = "receipt"
	// trainKeepFiles is how long an adapter and its receipt wait for the requester.
	trainKeepFiles = 30 * 24 * time.Hour
	// trainKeepJobs is how long a finished job stays readable.
	trainKeepJobs = 90 * 24 * time.Hour
)

// expectedLocked says what a file under cid is and to which claim it belongs, or nil when nothing asks for one.
func (b *trainBoard) expectedLocked(cid string) (kind string, claim *trainRecord) {
	if c := b.recs[cid]; c != nil && c.kind == sharepkg.LoraClaimFormat {
		return trainPackage, c
	}
	for _, r := range b.recs {
		if r.kind != sharepkg.LoraResultFormat || !r.dist.Kept {
			continue
		}
		switch cid {
		case r.dist.AdapterCID:
			return trainAdapter, b.recs[r.dist.ClaimCID]
		case r.dist.ReceiptCID:
			return trainReceipt, b.recs[r.dist.ClaimCID]
		}
	}
	return "", nil
}

// fileCodeRe is the shape of a refusal code of copyPackage, copyNamed and the statement reader.
var fileCodeRe = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

// upload handles PUT /v1/training/files/{cid} with the file as the request body.
func (b *trainBoard) upload(w http.ResponseWriter, r *http.Request, k *APIKey, cid string) *apiErr {
	b.mu.Lock()
	kind, claim := b.expectedLocked(cid)
	e := b.mayUploadLocked(kind, claim, k)
	if e == nil && b.files[cid] != nil {
		f := *b.files[cid]
		b.mu.Unlock()
		return ok200(w, Map{"cid": cid, "kind": f.Kind, "bytes": f.Bytes})
	}
	limit := b.maxFile
	if e == nil && r.ContentLength > limit {
		e = newErr(413, "the file is larger than this board takes", "too_large")
	}
	if r.ContentLength > 0 {
		limit = r.ContentLength
	}
	// SECURITY: running uploads count against the quota before their bytes arrive (CWE-770).
	if e == nil && b.stored+b.incoming+limit > b.quota {
		e = newErr(507, "the board's file store is full", "storage_full")
	}
	if e != nil {
		b.mu.Unlock()
		return e
	}
	select {
	case b.slots <- struct{}{}:
	default:
		b.mu.Unlock()
		e := newErr(429, "other uploads are running", "rate_limit_exceeded")
		e.retry = 5
		return e
	}
	b.incoming += limit
	job := b.recs[claim.job]
	want := packageWant{job: job.CID, from: job.signer, to: claim.signer, key: claim.dist.DataKeyCID}
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.incoming -= limit
		b.mu.Unlock()
		<-b.slots
	}()

	r.Body = http.MaxBytesReader(w, r.Body, limit)
	// The server's 30 s read timeout suits API calls, not files; the longer one is bounded by the size (CWE-400).
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(mirrorTransferTime(limit)))
	// SECURITY: a random name in the board's own folder, owner-only from creation (CWE-377, CWE-732).
	tmp, err := accounts.CreatePrivateTemp(b.path("files"), "upload.*.tmp")
	if err != nil {
		return newErr(500, "could not store the file", "internal_error")
	}
	defer os.Remove(tmp.Name()) // a no-op once the file has its name
	var size int64
	if kind == trainPackage {
		size, err = copyPackage(tmp, r.Body, want)
	} else {
		size, err = copyNamed(tmp, r.Body, cid)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return refusedFile(err, kind, k.ID)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	// SECURITY: the job may have changed while the bytes arrived (CWE-367).
	kind2, claim2 := b.expectedLocked(cid)
	if kind2 != kind || claim2 != claim {
		return newErr(409, "the job changed during the upload", "conflict")
	}
	if e := b.mayUploadLocked(kind, claim, k); e != nil {
		return e
	}
	if b.files[cid] == nil {
		if err := replacefile.Rename(tmp.Name(), b.path("files", cid)); err != nil { // waits for a virus scanner on Windows
			return newErr(500, "could not store the file", "internal_error")
		}
		now := b.now().UnixMilli()
		b.files[cid], b.stored = &trainFile{CID: cid, Kind: kind, Claim: claim.CID, Bytes: size, At: now}, b.stored+size
		if kind == trainPackage {
			claim.Sent = now
		}
		if err := b.saveLocked(); err != nil {
			log.Printf("training board: index write failed")
		}
		log.Printf("training board: file key=%s kind=%s cid=%s bytes=%d", k.ID, kind, cid, size)
	}
	send(w, 201, Map{"cid": cid, "kind": kind, "bytes": size}, nil)
	return nil
}

// refusedFile turns an error of a running upload into the answer.
//
// SECURITY: an error of the disk or the connection names paths and addresses; the caller gets fixed words for it, and
// only the codes of the checks below as they are (CWE-209).
func refusedFile(err error, kind, key string) *apiErr {
	var big *http.MaxBytesError
	if errors.As(err, &big) {
		return newErr(413, "the file is larger than announced or than this board takes", "too_large")
	}
	var disk *fs.PathError
	if errors.As(err, &disk) {
		log.Printf("training board: a file could not be stored key=%s kind=%s", key, kind)
		return newErr(507, "the file could not be stored", "storage_full")
	}
	why := err.Error()
	if !fileCodeRe.MatchString(why) {
		why = "unreadable"
	}
	log.Printf("training board: file refused key=%s kind=%s why=%s", key, kind, why)
	return newErr(400, "the file was refused ("+why+")", "bad_file")
}

// mayUploadLocked checks that key k owes the file: the requester the data, the provider the adapter and receipt.
func (b *trainBoard) mayUploadLocked(kind string, claim *trainRecord, k *APIKey) *apiErr {
	if claim == nil || b.recs[claim.job] == nil {
		return newErr(404, "nothing on this board asks for this file", "not_found")
	}
	owner := claim.By
	if kind == trainPackage {
		owner = b.recs[claim.job].By
	}
	if owner != k.ID {
		return newErr(404, "nothing on this board asks for this file", "not_found") // SECURITY: no hint for others (CWE-204)
	}
	if kind == trainPackage && claim.Sent == 0 && !b.workingLocked(claim) {
		return newErr(409, "the claim has expired", "not_valid_now")
	}
	if kind == trainPackage && claim.Sent != 0 && b.files[claim.CID] == nil {
		return newErr(409, "the data of this claim was already sent", "conflict")
	}
	return nil
}

// packageWant is what the header of a sealed package must say.
type packageWant struct{ job, from, to, key string }

// copyPackage writes a sealed package to dst after its signed header matched want, and returns its size.
//
// Security: the header is read and verified before a byte of the rest is written, and the length must be exactly the one
// that follows from the signed plain size (CWE-345).
func copyPackage(dst io.Writer, src io.Reader, want packageWant) (int64, error) {
	front := make([]byte, 16, 16+sharepkg.MaxLoraStatement)
	if _, err := io.ReadFull(src, front); err != nil {
		return 0, errors.New("bad_package")
	}
	n, err := sharepkg.LoraPackageHead(front)
	if err != nil {
		return 0, err
	}
	front = front[:n]
	if _, err := io.ReadFull(src, front[16:]); err != nil {
		return 0, errors.New("bad_package")
	}
	p, err := sharepkg.VerifyLoraPackage(front, sharepkg.PolicyFromEnv())
	if err != nil {
		return 0, err
	}
	if p.Signer != want.from || p.JobCID != want.job || p.To != want.to || p.DataKey != want.key {
		return 0, errors.New("other_claim")
	}
	if _, err := dst.Write(front); err != nil {
		return 0, err
	}
	rest, err := io.Copy(dst, src)
	if err != nil {
		return 0, err
	}
	if int64(n)+rest != p.Size {
		return 0, errors.New("wrong_size")
	}
	return p.Size, nil
}

// copyNamed writes a file to dst and checks that its content id is cid.
func copyNamed(dst io.Writer, src io.Reader, cid string) (int64, error) {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), src)
	if err != nil {
		return 0, err
	}
	if got, err := sharepkg.CIDOfDigest(hex.EncodeToString(h.Sum(nil))); err != nil || got != cid {
		return 0, errors.New("other_content")
	}
	return n, nil
}

// download handles GET /v1/training/files/{cid} for the two parties of the job.
func (b *trainBoard) download(w http.ResponseWriter, k *APIKey, cid string) *apiErr {
	b.mu.Lock()
	f := b.files[cid]
	var claim, job *trainRecord
	if f != nil {
		if claim = b.recs[f.Claim]; claim != nil {
			job = b.recs[claim.job]
		}
	}
	// SECURITY: the requester and the chosen provider only, not even an admin key; others cannot tell whether the file
	// exists (CWE-639, CWE-204).
	if job == nil || (job.By != k.ID && claim.By != k.ID) {
		b.mu.Unlock()
		return newErr(404, "no such file", "not_found")
	}
	size, kind := f.Bytes, f.Kind
	in, err := replacefile.Open(b.path("files", f.CID)) // SECURITY: the name comes from the board, checked as a content id (CWE-22)
	if err != nil {
		b.mu.Unlock()
		return newErr(500, "the stored file cannot be read", "internal_error")
	}
	defer in.Close()
	if kind == trainAdapter && job.By == k.ID && claim.Taken == 0 {
		claim.Taken = b.now().UnixMilli() // from now on the requester owes a verdict (train_credits.go)
		if err := b.saveLocked(); err != nil {
			log.Printf("training board: index write failed")
		}
	}
	b.mu.Unlock()
	// SECURITY: a stalled reader cannot hold the connection forever (CWE-400).
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(mirrorTransferTime(size)))
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	h.Set("Content-Disposition", `attachment; filename="`+filepath.Base(cid)+`"`)
	w.WriteHeader(http.StatusOK)
	if _, err := io.Copy(w, in); err != nil {
		log.Printf("training board: a download was cut short cid=%s", cid)
	}
	return nil
}

// sweep removes what is no longer needed and settles credits; the gateway's maintenance loop calls it.
func (b *trainBoard) sweep() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	changed := false
	old := func(ms int64, keep time.Duration) bool { return now.Sub(time.UnixMilli(ms)) >= keep }
	for cid, f := range b.files {
		claim := b.recs[f.Claim]
		// SECURITY: sealed data does not outlive its purpose (NIST SI-12).
		if (f.Kind == trainPackage && !b.workingLocked(claim)) || (f.Kind != trainPackage && old(f.At, trainKeepFiles)) {
			b.dropFile(cid)
			changed = true
		}
	}
	for _, r := range b.recs {
		switch {
		case r.offer != nil && b.pastLocked(r.offer.ExpiresAt):
			b.dropRecord(r)
			changed = true
		case r.kind == sharepkg.LoraJobFormat:
			changed = b.settleLocked(r, now) || changed
			m := b.money[r.CID]
			if b.pastLocked(r.dist.ExpiresAt) && (m == nil || m.Closed) && old(b.lastLocked(r), trainKeepJobs) {
				b.dropJob(r)
				changed = true
			}
		}
	}
	for key, l := range b.posts {
		if len(l) == 0 || now.Sub(l[len(l)-1]) >= time.Hour {
			delete(b.posts, key)
		}
	}
	if changed {
		if err := b.saveLocked(); err != nil {
			log.Printf("training board: index write failed")
		}
	}
}

// lastLocked is when the last record of a job arrived, Unix ms.
func (b *trainBoard) lastLocked(job *trainRecord) int64 {
	last := job.At
	for _, r := range b.threads[job.CID] {
		last = max(last, r.At)
	}
	return last
}
