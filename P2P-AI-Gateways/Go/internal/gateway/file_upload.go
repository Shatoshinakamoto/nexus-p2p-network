// file_upload.go reads the body of a one-request upload (POST /v1/files, attachments_api.go) and bounds what
// unfinished uploads can hold on disk (docs/features/upload-sessions.md, "Files in one request").
//
// The form is read part by part, and the file goes straight into the upload staging folder, is hashed on the way
// and is then moved into the attachment store or removed. http.Request.ParseMultipartForm must not be used here: it
// puts larger files into the system's temporary folder and leaves removing them to the caller (CWE-459).
//
// Trust boundary: the whole request is untrusted; the caller has checked the API key and its limits before.
// Inputs: the multipart/form-data body. Outputs: one file in the staging folder and two short text fields.
//
// SECURITY controls:
//   - One file of at most GATEWAY_MAX_ATTACHMENT_BYTES, short text fields and few parts; the caller caps the body as
//     a whole (CWE-400, CWE-770, NIST SC-5).
//   - A bounded number of uploads at a time, per key and for the gateway, so the unfinished ones hold a bounded
//     amount of disk space (fileSlots).
//   - The file has a random name and mode 0600 in the gateway's own folder; nothing from the request is part of a
//     path (CWE-22, CWE-377, CWE-732).
//   - No copy stays behind (CWE-459, NIST SI-12): removed on every return, after a crash by the staging cleanup
//     (internal/uploads, SweepTemp), and what earlier versions left in the system's temporary folder is removed once
//     (cleanOldUploadCopies).
//
// Dependencies: Go standard library; the internal accounts package for the owner check on old copies.
package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
)

const (
	fileFormMaxParts  = 32               // parts in one form; clients send one to three
	fileFormMaxText   = 1 << 10          // bytes of one text field; both have shorter limits of their own
	fileUploadsMax    = 32               // one-request uploads at a time, gateway-wide
	fileUploadsPerKey = 8                // and per API key (admin keys: only the gateway-wide limit)
	fileUploadWait    = 10 * time.Second // how long an upload waits for its turn before the gateway answers busy
	fileUploadTime    = 30 * time.Second // time to send the body, as for every other request (the server's read timeout)

	oldUploadCopyAge  = time.Hour // copies in the temporary folder younger than this may belong to a running program
	oldUploadCopyScan = 200000    // entries of the temporary folder that are looked at, at most
)

// fileSlots bounds how many one-request uploads are read at the same time.
type fileSlots struct {
	max, perKey int
	wait        time.Duration // how long take waits
	mu          sync.Mutex
	total       int
	byKey       map[string]int
	freed       chan struct{} // closed and replaced whenever a slot is given back
}

// newFileSlots returns the limiter for files of at most maxFile bytes.
//
// Security: unfinished uploads together never hold more than the staging quota (CWE-770): with a large
// GATEWAY_MAX_ATTACHMENT_BYTES fewer uploads run at a time, but always one.
func newFileSlots(maxFile, stagingQuota int64) *fileSlots {
	fit := max(1, stagingQuota/max(1, maxFile))
	return &fileSlots{max: int(min(fileUploadsMax, fit)), perKey: fileUploadsPerKey, wait: fileUploadWait,
		byKey: map[string]int{}, freed: make(chan struct{})}
}

// take waits at most s.wait for a slot of key and returns the function that gives it back; the caller calls it
// exactly once. Without a slot it returns 429 (this key has too many) or 503 (the gateway has too many), both with
// Retry-After, as for inference requests (acquireSlots).
//
// Security: both limits are checked and the slot is taken in one critical section (CWE-362); the map holds only
// keys with uploads in progress (CWE-400).
func (s *fileSlots) take(ctx context.Context, key *APIKey) (func(), *apiErr) {
	over := time.NewTimer(s.wait)
	defer over.Stop()
	for {
		s.mu.Lock()
		keyFull := key.Role != "admin" && s.byKey[key.ID] >= s.perKey
		if s.total < s.max && !keyFull {
			s.total++
			s.byKey[key.ID]++
			s.mu.Unlock()
			return func() { s.release(key.ID) }, nil
		}
		freed := s.freed
		s.mu.Unlock()
		select {
		case <-freed:
			continue
		case <-over.C:
		case <-ctx.Done():
		}
		e := newErr(503, "gateway busy", "overloaded")
		if keyFull {
			e = newErr(429, "too many concurrent uploads", "concurrency_limit")
		}
		e.retry = 2
		return nil, e
	}
}

// release gives a slot back and wakes the waiting uploads.
func (s *fileSlots) release(keyID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total--
	if s.byKey[keyID]--; s.byKey[keyID] <= 0 {
		delete(s.byKey, keyID)
	}
	close(s.freed)
	s.freed = make(chan struct{})
}

// fileForm is one received upload form.
type fileForm struct {
	path               string // the received file; whoever has the form removes it (or moves it into the store)
	filename           string // as sent, not checked yet
	purpose, sessionID string // as sent, not checked yet
	size               int64
	sha256             string
	head               []byte // the first 512 bytes, for the type check
}

// readFileForm reads an upload form from r and writes its file to a new file in dir. The first part named "file"
// that has a file name is the file; of the text fields "purpose" and "session_id" the first value counts (they may
// also stand in the URL, as before); every other part is skipped.
//
// It returns the form, or the answer for the client: 400 for a body that is no complete form, holds no file or has
// an overlong field, 413 for a file over maxFile bytes or a body over the caller's cap, 503 when the file cannot be
// written. After an error no file is left.
func readFileForm(r *http.Request, dir string, maxFile int64) (f *fileForm, e *apiErr) {
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, badForm(err)
	}
	q := r.URL.Query()
	form := &fileForm{purpose: q.Get("purpose"), sessionID: q.Get("session_id")}
	defer func() {
		if e != nil && form.path != "" {
			_ = os.Remove(form.path) // SECURITY: a refused upload leaves nothing on disk (CWE-459)
		}
	}()
	for n := 0; ; n++ {
		p, err := mr.NextPart()
		// SECURITY: compared with ==, because a body that was cut off in the form's last line gives an error that wraps
		// io.EOF, and such a form is refused (CWE-354). A file that was cut off is noticed in receive.
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, badForm(err)
		}
		if n >= fileFormMaxParts {
			return nil, badForm(errors.New("too many parts"))
		}
		name, isFile := p.FormName(), p.FileName() != ""
		switch {
		case name == "file" && isFile && form.path == "":
			if e := form.receive(r, p, dir, maxFile); e != nil {
				return nil, e
			}
		case name == "purpose" && !isFile && form.purpose == "":
			if form.purpose, err = formText(p); err != nil {
				return nil, badForm(err)
			}
		case name == "session_id" && !isFile && form.sessionID == "":
			if form.sessionID, err = formText(p); err != nil {
				return nil, badForm(err)
			}
		}
	}
	if form.path == "" {
		return nil, newErr(400, "missing multipart file field", "invalid_request")
	}
	return form, nil
}

// receive writes the file part p to a new file in dir, hashing it on the way.
func (f *fileForm) receive(r *http.Request, p *multipart.Part, dir string, maxFile int64) *apiErr {
	tmp, err := os.CreateTemp(dir, "file-*.tmp") // 0600; internal/uploads knows the name (SweepTemp)
	if err != nil {
		log.Printf("files: the staging folder cannot be written: %s", diskReason(err))
		return newErr(503, "storage unavailable; retry shortly", "busy")
	}
	f.path, f.filename = tmp.Name(), p.FileName()
	h, head := sha256.New(), &headBuf{}
	// SECURITY: one byte more than allowed is enough to know that the file is too large (CWE-400).
	n, err := io.Copy(io.MultiWriter(tmp, h, head), io.LimitReader(p, maxFile+1))
	cerr := tmp.Close()
	var pe *os.PathError
	if err == nil {
		err = cerr
	}
	if errors.As(err, &pe) { // writing failed (a full disk), not reading
		log.Printf("files: an upload could not be written to the staging folder: %s", diskReason(err))
		return newErr(503, "storage unavailable; retry shortly", "busy")
	}
	if err != nil {
		return badForm(err)
	}
	if n > maxFile {
		// The rest of the body, at most the caller's cap, is read and dropped: a client that is still sending would
		// otherwise see a reset connection in place of the answer (drainRejected does not read after a 413).
		_, _ = io.Copy(io.Discard, r.Body)
		return newErr(413, "attachment too large", "too_large")
	}
	f.size, f.sha256, f.head = n, hex.EncodeToString(h.Sum(nil)), head.b
	return nil
}

// diskReason is the operating system's reason for a failed file operation, without the path (CWE-532).
func diskReason(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return "unknown"
}

// formText returns the value of a text field.
func formText(p *multipart.Part) (string, error) {
	b, err := io.ReadAll(io.LimitReader(p, fileFormMaxText+1))
	if err == nil && len(b) > fileFormMaxText {
		err = errors.New("form field too long")
	}
	return string(b), err
}

// badForm is the answer to a body that cannot be read as an upload form.
func badForm(err error) *apiErr {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return newErr(413, "attachment too large", "too_large")
	}
	return newErr(400, "invalid multipart upload", "invalid_request") // no detail of the error (CWE-209)
}

// oldUploadCopy matches the names Go's multipart package gives to its temporary files.
var oldUploadCopy = regexp.MustCompile(`^multipart-[0-9]{1,20}$`)

// cleanOldUploadCopies removes the copies of uploads that gateway versions before 2026-12-22 left in the system's
// temporary folder dir: at start, and once more after oldUploadCopyAge for those made shortly before the update.
// Then it ends, because this version makes none.
func (g *Gateway) cleanOldUploadCopies(dir string) {
	start := time.Now()
	clean := func(before time.Time) {
		if n := removeOldUploadCopies(dir, before); n > 0 {
			log.Printf("uploads: removed %d upload copies that an earlier gateway version left in the temporary folder", n)
		}
	}
	clean(start.Add(-oldUploadCopyAge))
	select {
	case <-g.stop:
	case <-time.After(oldUploadCopyAge):
		clean(start)
	}
}

// removeOldUploadCopies deletes the upload copies in dir that were last written before the given time and returns
// how many it deleted.
//
// Security: the folder is shared with other programs and users, so only what can be such a copy is deleted: a regular
// file, not a link (CWE-59), with the exact name form, owned by this user and, on POSIX systems, with Go's mode 0600.
// The number of entries looked at is bounded (CWE-400).
func removeOldUploadCopies(dir string, before time.Time) int {
	d, err := os.Open(dir)
	if err != nil {
		return 0
	}
	defer d.Close()
	removed := 0
	for seen := 0; seen < oldUploadCopyScan; {
		entries, err := d.ReadDir(1000)
		for _, en := range entries {
			if !oldUploadCopy.MatchString(en.Name()) || !en.Type().IsRegular() {
				continue
			}
			path := filepath.Join(dir, en.Name())
			st, err := en.Info()
			if err != nil || !st.ModTime().Before(before) || !accounts.OwnFile(path) {
				continue
			}
			if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 { // Windows reports no such modes
				continue
			}
			if os.Remove(path) == nil {
				removed++
			}
		}
		seen += len(entries)
		if err != nil { // io.EOF at the end of the folder
			break
		}
	}
	return removed
}
