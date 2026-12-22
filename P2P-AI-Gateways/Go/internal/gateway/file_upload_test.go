// file_upload_test.go checks POST /v1/files as a whole: which forms are accepted, that no copy of an upload stays on
// disk whatever the outcome, that unfinished uploads are limited, and that copies left by earlier versions are
// removed without touching anybody else's files.
package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// formPart is one part of a test form; a part with a file name is a file.
type formPart struct {
	field, filename, value string
}

// buildForm encodes parts as multipart/form-data and returns the body and its content type.
func buildForm(t *testing.T, parts []formPart) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		h := textproto.MIMEHeader{}
		d := fmt.Sprintf(`form-data; name=%q`, p.field)
		if p.filename != "" {
			d += fmt.Sprintf(`; filename=%q`, p.filename)
		}
		h.Set("Content-Disposition", d)
		w, err := mw.CreatePart(h)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, p.value)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), mw.FormDataContentType()
}

// postFile sends body to POST /v1/files (query is appended to the path).
func postFile(t *testing.T, e *env, key, query string, body []byte, ctype string) resp {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+"/v1/files"+query, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", ctype)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	raw, _ := io.ReadAll(r.Body)
	var j Map
	_ = json.Unmarshal(raw, &j)
	return resp{r.StatusCode, j, string(raw), r.Header}
}

// privateTempFolder points the system's temporary folder at a new empty one for this test and returns it.
func privateTempFolder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} { // Unix; Windows
		t.Setenv(name, dir)
	}
	if got := os.TempDir(); filepath.Clean(got) != filepath.Clean(dir) {
		t.Fatalf("temporary folder is %q, want %q", got, dir)
	}
	return dir
}

// noCopies fails when the temporary folder holds anything or the staging folder holds a received file.
func noCopies(t *testing.T, e *env, tmp, what string) {
	t.Helper()
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("%s: %d entries in the temporary folder, first %q", what, len(left), left[0].Name())
	}
	if left, _ := filepath.Glob(filepath.Join(e.gw.uploads.dir, "file-*")); len(left) != 0 {
		t.Errorf("%s: %d received files stay in the staging folder", what, len(left))
	}
}

func TestFileUploadLeavesNoCopy(t *testing.T) {
	tmp := privateTempFolder(t)
	e, key := uploadTestEnv(t, func(c *Config) {
		c.MaxAttachmentBytes, c.UploadMaxFileBytes = 4<<20, 4<<20
		c.UploadOwnerQuotaBytes, c.UploadStagingQuotaBytes = 11<<20, 16<<20
	})
	text := func(n int) string { return strings.Repeat("0123456789abcde\n", n/16) }
	big := text(3 << 20) // over the size that Go's own form parser keeps in memory
	for _, c := range []struct {
		name  string
		parts []formPart
		cut   int // bytes missing at the end of the body
		want  int
	}{
		{"stored", []formPart{{"file", "a.txt", big}}, 0, 201},
		{"small", []formPart{{"file", "b.txt", "hello\n"}}, 0, 201},
		{"empty", []formPart{{"file", "c.txt", ""}}, 0, 201},
		{"exactly the limit", []formPart{{"file", "d.txt", text(4 << 20)}}, 0, 201},
		{"second file ignored", []formPart{{"file", "e.txt", "first\n"}, {"file", "f.txt", big}}, 0, 201},
		{"type refused", []formPart{{"file", "a.html", big}}, 0, 415},
		{"disguised binary", []formPart{{"file", "a.txt", "\x7fELF\x02\x01\x01\x00" + strings.Repeat("\x00", 2<<20)}}, 0, 415},
		{"name refused", []formPart{{"file", "..", big}}, 0, 400},
		{"session refused", []formPart{{"file", "a.txt", big}, {"session_id", "", "a b"}}, 0, 400},
		{"purpose refused", []formPart{{"file", "a.txt", big}, {"purpose", "", "../x"}}, 0, 400},
		{"one byte too large", []formPart{{"file", "a.txt", text(4<<20) + "x"}}, 0, 413},
		{"body over the cap", []formPart{{"file", "a.txt", text(6 << 20)}}, 0, 413},
		{"other field over the cap", []formPart{{"file", "a.txt", big}, {"x", "", text(3 << 20)}}, 0, 413},
		{"cut in the file", []formPart{{"file", "a.txt", big}}, 1 << 20, 400},
		{"cut in the closing line", []formPart{{"file", "a.txt", big}}, 40, 400},
		{"cut before the final dashes", []formPart{{"file", "a.txt", big}}, 4, 400},
		{"without the last line end", []formPart{{"file", "g.txt", "hello\n"}}, 2, 201},
		{"no file name", []formPart{{"file", "", big}}, 0, 400},
		{"over the quota", []formPart{{"file", "a.txt", text(4 << 20)}}, 0, 429}, // 7 MiB stored above, 11 allowed
	} {
		body, ctype := buildForm(t, c.parts)
		before := e.gw.AttachmentStore.UsedBytesWhere(func(string) bool { return true })
		r := postFile(t, e, key, "", body[:len(body)-c.cut], ctype)
		if r.status != c.want {
			t.Errorf("%s: status %d, want %d: %s", c.name, r.status, c.want, r.text)
		}
		after := e.gw.AttachmentStore.UsedBytesWhere(func(string) bool { return true })
		if c.want != 201 && after != before {
			t.Errorf("%s: a refused upload was stored", c.name)
		}
		if c.want == 201 {
			want := c.parts[0].value
			id, _ := r.json["id"].(string)
			got, err := os.ReadFile(filepath.Join(e.gw.Cfg.AttachmentDir, id))
			if err != nil || string(got) != want || r.json["sha256"] != sha256Hex([]byte(want)) || r.json["bytes"] != float64(len(want)) {
				t.Errorf("%s: stored content differs (%v): %s", c.name, err, r.text)
			}
		}
		noCopies(t, e, tmp, c.name)
	}
	if n := len(e.gw.uploads.files.byKey); n != 0 || e.gw.uploads.files.total != 0 {
		t.Errorf("slots still taken after every upload ended: %d keys, %d in total", n, e.gw.uploads.files.total)
	}
}

func TestFileUploadClientGone(t *testing.T) {
	tmp := privateTempFolder(t)
	e, key := uploadTestEnv(t, func(c *Config) {
		c.MaxAttachmentBytes, c.UploadMaxFileBytes = 4<<20, 4<<20
		c.UploadOwnerQuotaBytes = 8 << 20
	})
	body, ctype := buildForm(t, []formPart{{"file", "a.txt", strings.Repeat("0123456789abcde\n", 3<<16)}})
	c, err := net.Dial("tcp", strings.TrimPrefix(e.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "POST /v1/files HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n", key, ctype, len(body))
	if _, err := c.Write(body[:2<<20]); err != nil {
		t.Fatal(err)
	}
	received := func() bool {
		m, _ := filepath.Glob(filepath.Join(e.gw.uploads.dir, "file-*"))
		return len(m) == 1
	}
	waitUntil(t, "the upload is being received", received)
	c.Close()
	waitUntil(t, "the unfinished file is removed", func() bool { return !received() })
	waitUntil(t, "its slot is free", func() bool {
		s := e.gw.uploads.files
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.total == 0
	})
	noCopies(t, e, tmp, "client gone")
	if n := len(e.gw.AttachmentStore.items); n != 0 {
		t.Fatalf("%d files stored", n)
	}
}

func TestFileUploadFormRules(t *testing.T) {
	e, key := uploadTestEnv(t, nil)
	file := formPart{"file", "a.txt", "hello\n"}
	many := func(n int) []formPart {
		p := []formPart{file}
		for range n - 1 {
			p = append(p, formPart{"x", "", "y"})
		}
		return p
	}
	for _, c := range []struct {
		name, query      string
		parts            []formPart
		want             int
		purpose, session string
	}{
		{"file only", "", []formPart{file}, 201, "chat_input", ""},
		{"fields before the file", "", []formPart{{"purpose", "", "notes"}, {"session_id", "", "s-1"}, file}, 201, "notes", "s-1"},
		{"fields after the file", "", []formPart{file, {"purpose", "", " notes "}, {"session_id", "", "s-1"}}, 201, "notes", "s-1"},
		{"first value counts", "", []formPart{{"purpose", "", "one"}, {"purpose", "", "two"}, file}, 201, "one", ""},
		{"fields in the URL", "?purpose=url&session_id=s-2", []formPart{{"purpose", "", "form"}, file}, 201, "url", "s-2"},
		{"unknown fields are skipped", "", []formPart{{"expires_after[anchor]", "", "created_at"}, {"extra", "b.bin", "\x00"}, file}, 201, "chat_input", ""},
		{"a field sent as a file is no field", "", []formPart{{"purpose", "p.txt", "notes"}, file}, 201, "chat_input", ""},
		{"as many parts as allowed", "", many(fileFormMaxParts), 201, "chat_input", ""},
		{"too many parts", "", many(fileFormMaxParts + 1), 400, "", ""},
		{"overlong field", "", []formPart{file, {"purpose", "", strings.Repeat(" ", fileFormMaxText) + "x"}}, 400, "", ""},
		{"no file", "", []formPart{{"purpose", "", "notes"}}, 400, "", ""},
		{"file under another name", "", []formPart{{"upload", "a.txt", "hello\n"}}, 400, "", ""},
		{"no parts", "", nil, 400, "", ""},
	} {
		body, ctype := buildForm(t, c.parts)
		r := postFile(t, e, key, c.query, body, ctype)
		if r.status != c.want {
			t.Errorf("%s: status %d, want %d: %s", c.name, r.status, c.want, r.text)
			continue
		}
		if c.want != 201 {
			continue
		}
		id, _ := r.json["id"].(string)
		if rec := e.gw.AttachmentStore.items[id]; rec == nil || rec.Purpose != c.purpose || rec.SessionID != c.session {
			t.Errorf("%s: record %+v, want purpose %q session %q", c.name, rec, c.purpose, c.session)
		}
	}
	for _, ctype := range []string{"", "application/json", "multipart/form-data", "multipart/mixed; boundary=x"} {
		if r := postFile(t, e, key, "", []byte("{}"), ctype); r.status != 400 {
			t.Errorf("content type %q: status %d", ctype, r.status)
		}
	}
	noFiles, _ := filepath.Glob(filepath.Join(e.gw.uploads.dir, "file-*"))
	if len(noFiles) != 0 {
		t.Errorf("%d received files stay in the staging folder", len(noFiles))
	}
}

func TestFileUploadStagingUnavailable(t *testing.T) {
	e, key := uploadTestEnv(t, nil)
	e.gw.uploads.dir = filepath.Join(t.TempDir(), "gone")
	body, ctype := buildForm(t, []formPart{{"file", "a.txt", "hello\n"}})
	r := postFile(t, e, key, "", body, ctype)
	if r.status != 503 || strings.Contains(r.text, "gone") {
		t.Fatalf("status %d: %s", r.status, r.text)
	}
}

func TestFileSlots(t *testing.T) {
	user, other, admin := &APIKey{ID: "u"}, &APIKey{ID: "o"}, &APIKey{ID: "a", Role: "admin"}
	ctx := context.Background()
	s := newFileSlots(1, 3)
	s.perKey, s.wait = 2, 20*time.Millisecond
	free1, e1 := s.take(ctx, user)
	free2, e2 := s.take(ctx, user)
	if e1 != nil || e2 != nil {
		t.Fatal("no slot for the first uploads")
	}
	if _, e := s.take(ctx, user); e == nil || e.status != 429 || e.retry <= 0 {
		t.Fatalf("third upload of one key: %+v", e)
	}
	free3, e3 := s.take(ctx, other)
	if e3 != nil {
		t.Fatal("another key was refused while the gateway has room")
	}
	for _, k := range []*APIKey{other, admin} {
		if _, e := s.take(ctx, k); e == nil || e.status != 503 || e.retry <= 0 {
			t.Fatalf("gateway-wide limit for %s: %+v", k.ID, e)
		}
	}
	// An upload that waits gets the slot as soon as one is given back.
	s.wait = 5 * time.Second
	got := make(chan func())
	go func() {
		f, e := s.take(ctx, user)
		if e != nil {
			t.Errorf("waiting upload refused: %+v", e)
		}
		got <- f
	}()
	time.Sleep(20 * time.Millisecond)
	free3() // room for the gateway, but the key still has two
	select {
	case <-got:
		t.Fatal("the key got a third slot")
	case <-time.After(50 * time.Millisecond):
	}
	free1()
	free4 := <-got
	// A client that went away stops waiting.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, e := s.take(gone, user); e == nil {
		t.Fatal("slot taken for a client that is gone")
	}
	free2()
	free4()
	if s.total != 0 || len(s.byKey) != 0 {
		t.Fatalf("after all uploads: %d slots, %d keys", s.total, len(s.byKey))
	}
	// Admin keys are held by the gateway-wide limit only.
	for i := range 3 {
		if _, e := s.take(ctx, admin); e != nil {
			t.Fatalf("admin upload %d refused", i)
		}
	}
}

func TestFileSlotsFitTheStagingQuota(t *testing.T) {
	for _, c := range []struct {
		file, quota int64
		want        int
	}{{8 << 20, 20 << 30, fileUploadsMax}, {1 << 30, 20 << 30, 20}, {1 << 30, 1 << 30, 1}, {4 << 30, 1 << 30, 1}, {0, 0, 1}} {
		if s := newFileSlots(c.file, c.quota); s.max != c.want {
			t.Errorf("files of %d in %d: %d at a time, want %d", c.file, c.quota, s.max, c.want)
		}
	}
}

func TestFileUploadWaitsForItsTurn(t *testing.T) {
	e, key := uploadTestEnv(t, nil) // 4 MiB of staging, 1 MiB per file: 4 at a time
	s := e.gw.uploads.files
	var frees []func()
	for range s.max {
		f, err := s.take(context.Background(), &APIKey{ID: "elsewhere", Role: "admin"})
		if err != nil {
			t.Fatal("no slot")
		}
		frees = append(frees, f)
	}
	body, ctype := buildForm(t, []formPart{{"file", "a.txt", "hello\n"}})
	s.wait = 20 * time.Millisecond
	if r := postFile(t, e, key, "", body, ctype); r.status != 503 || r.h.Get("Retry-After") == "" {
		t.Fatalf("busy gateway: %d %s", r.status, r.text)
	}
	s.wait = 5 * time.Second
	time.AfterFunc(50*time.Millisecond, frees[0])
	if r := postFile(t, e, key, "", body, ctype); r.status != 201 {
		t.Fatalf("after a slot was given back: %d %s", r.status, r.text)
	}
	for _, f := range frees[1:] {
		f()
	}
}

func TestOldUploadCopies(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	write := func(name string, age time.Duration, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("user content"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("multipart-1234567890", 3*time.Hour, 0o600)
	write("multipart-7", 61*time.Minute, 0o600)
	keep := []string{
		write("multipart-42", 5*time.Minute, 0o600), // may belong to a running program
		write("multipart-", 3*time.Hour, 0o600),
		write("multipart-12a", 3*time.Hour, 0o600),
		write("multipart-12.txt", 3*time.Hour, 0o600),
		write("my-multipart-12", 3*time.Hour, 0o600),
		write("notes.txt", 3*time.Hour, 0o600),
	}
	sub := filepath.Join(dir, "multipart-99")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(sub, now.Add(-3*time.Hour), now.Add(-3*time.Hour))
	keep = append(keep, sub)
	if runtime.GOOS != "windows" { // no POSIX modes there, and links need a privilege
		keep = append(keep, write("multipart-55", 3*time.Hour, 0o644)) // Go's copies are 0600
		link := filepath.Join(dir, "multipart-66")
		if err := os.Symlink(filepath.Join(dir, "notes.txt"), link); err != nil {
			t.Fatal(err)
		}
		keep = append(keep, link)
	}
	if n := removeOldUploadCopies(dir, now.Add(-oldUploadCopyAge)); n != 2 {
		t.Fatalf("removed %d, want 2", n)
	}
	for _, p := range keep {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s is gone", filepath.Base(p))
		}
	}
	// The second pass an hour later takes what was too young at start.
	if n := removeOldUploadCopies(dir, now); n != 1 {
		t.Fatalf("second pass removed %d, want 1", n)
	}
	if n := removeOldUploadCopies(filepath.Join(dir, "missing"), now); n != 0 {
		t.Fatalf("missing folder: %d", n)
	}
}

func TestOldUploadCopiesAreRemovedAtStart(t *testing.T) {
	tmp := privateTempFolder(t)
	old := filepath.Join(tmp, "multipart-1")
	if err := os.WriteFile(old, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	e, _ := uploadTestEnv(t, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- e.gw.Serve(ln) }()
	waitUntil(t, "the old copy is removed", func() bool { _, err := os.Lstat(old); return os.IsNotExist(err) })
	e.gw.Close()
	<-done
}
