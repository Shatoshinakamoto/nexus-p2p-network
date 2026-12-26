// manager_test.go covers the upload session manager, including the malicious and
// failure inputs the security controls in manager.go, policy.go and clamd.go exist for:
// oversized and short parts, digest mismatches, conflicting retries, cross-owner access,
// quota exhaustion, disguised file types, expiry and crash recovery.
package uploads

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func testLimits() Limits {
	l := DefaultLimits()
	l.PartBytes = 64 << 10
	l.MaxFileBytes = 1 << 20
	l.MaxParts = 16
	l.OwnerQuotaBytes = 2 << 20
	l.StagingQuotaBytes = 4 << 20
	l.MaxOpenPerOwner = 3
	return l
}

func newTestManager(t *testing.T, l Limits) (*Manager, string) {
	t.Helper()
	dir := t.TempDir()
	p, err := NewPolicy(nil)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(dir, l, p, nil)
	if err != nil {
		t.Fatal(err)
	}
	return m, dir
}

// storeFinalizer moves the assembled file into dst and records it.
func storeFinalizer(t *testing.T, dst string, got *[]Assembled) Finalizer {
	return func(a Assembled) (string, error) {
		*got = append(*got, a)
		if err := os.Rename(a.Path, filepath.Join(dst, "final")); err != nil {
			t.Fatal(err)
		}
		return "file-1", nil
	}
}

func upload(t *testing.T, m *Manager, s *Session, content []byte) {
	t.Helper()
	for n := 1; n <= s.PartCount; n++ {
		off := int64(n-1) * s.PartSize
		part := content[off : off+s.ExpectedPartSize(n)]
		if _, err := m.PutPart(s.OwnerID, s.ID, n, bytes.NewReader(part), digest(part)); err != nil {
			t.Fatalf("part %d: %v", n, err)
		}
	}
}

func textContent(n int) []byte { return bytes.Repeat([]byte("hello world\n"), n/12+1)[:n] }

func TestUploadHappyPathOutOfOrderAndIdempotent(t *testing.T) {
	m, _ := newTestManager(t, testLimits())
	content := textContent(150 << 10) // 3 parts: 64K, 64K, 22K
	s, err := m.Create(CreateRequest{OwnerID: "alice", Filename: "notes.txt", Purpose: "chat_input", Size: int64(len(content)), SHA256: digest(content)})
	if err != nil {
		t.Fatal(err)
	}
	if s.PartCount != 3 || s.ExpectedPartSize(3) != int64(len(content))-2*(64<<10) {
		t.Fatalf("layout: %+v", s)
	}
	// Out of order, with an idempotent retry of part 2.
	for _, n := range []int{3, 1, 2, 2} {
		off := int64(n-1) * s.PartSize
		part := content[off : off+s.ExpectedPartSize(n)]
		if _, err := m.PutPart("alice", s.ID, n, bytes.NewReader(part), digest(part)); err != nil {
			t.Fatalf("part %d: %v", n, err)
		}
	}
	dst := t.TempDir()
	var got []Assembled
	done, err := m.Complete("alice", s.ID, storeFinalizer(t, dst, &got))
	if err != nil {
		t.Fatal(err)
	}
	if done.State != StateCompleted || done.FileID != "file-1" || len(got) != 1 || got[0].MediaType != "text/plain; charset=utf-8" {
		t.Fatalf("complete: %+v %+v", done, got)
	}
	final, _ := os.ReadFile(filepath.Join(dst, "final"))
	if !bytes.Equal(final, content) {
		t.Fatal("assembled content differs")
	}
	// Idempotent completion does not finalize twice.
	again, err := m.Complete("alice", s.ID, storeFinalizer(t, dst, &got))
	if err != nil || again.FileID != "file-1" || len(got) != 1 {
		t.Fatalf("second complete: %v %+v %d", err, again, len(got))
	}
	// Staged parts are gone once completed.
	if _, err := os.Stat(m.sessionDir(s.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging dir still present: %v", err)
	}
}

func TestUploadPartValidation(t *testing.T) {
	m, _ := newTestManager(t, testLimits())
	content := textContent(100 << 10)
	s, err := m.Create(CreateRequest{OwnerID: "alice", Filename: "a.txt", Size: int64(len(content)), SHA256: digest(content)})
	if err != nil {
		t.Fatal(err)
	}
	p1 := content[:64<<10]
	cases := []struct {
		name string
		n    int
		body []byte
		sha  string
		want error
	}{
		{"part zero", 0, p1, digest(p1), ErrInvalid},
		{"part past end", 3, p1, digest(p1), ErrInvalid},
		{"missing digest", 1, p1, "", ErrInvalid},
		{"uppercase digest", 1, p1, strings.ToUpper(digest(p1)), ErrInvalid},
		{"oversized", 1, append(append([]byte{}, p1...), 'x'), digest(p1), ErrTooLarge},
		{"short", 1, p1[:100], digest(p1[:100]), ErrIncomplete},
		{"bad digest", 1, p1, digest([]byte("other")), ErrChecksum},
	}
	for _, c := range cases {
		if _, err := m.PutPart("alice", s.ID, c.n, bytes.NewReader(c.body), c.sha); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v want %v", c.name, err, c.want)
		}
	}
	if _, err := m.PutPart("alice", s.ID, 1, bytes.NewReader(p1), digest(p1)); err != nil {
		t.Fatal(err)
	}
	// A different body for an already stored part is a conflict and never overwrites.
	other := bytes.Repeat([]byte("z"), 64<<10)
	if _, err := m.PutPart("alice", s.ID, 1, bytes.NewReader(other), digest(other)); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting part: %v", err)
	}
	stored, _ := os.ReadFile(m.partPath(s.ID, 1))
	if !bytes.Equal(stored, p1) {
		t.Fatal("conflicting retry overwrote the stored part")
	}
	// Completion before every part arrives is refused.
	if _, err := m.Complete("alice", s.ID, func(Assembled) (string, error) { return "x", nil }); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("early complete: %v", err)
	}
	// No temp files remain from the refused parts.
	entries, _ := os.ReadDir(m.sessionDir(s.ID))
	if len(entries) != 1 {
		t.Fatalf("staging dir has %d entries, want 1", len(entries))
	}
}

func TestUploadCrossOwnerIsNotFound(t *testing.T) {
	m, _ := newTestManager(t, testLimits())
	content := textContent(1000)
	s, _ := m.Create(CreateRequest{OwnerID: "alice", Filename: "a.txt", Size: 1000, SHA256: digest(content)})
	if _, err := m.Get("mallory", s.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get: %v", err)
	}
	if _, err := m.PutPart("mallory", s.ID, 1, bytes.NewReader(content), digest(content)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("put: %v", err)
	}
	if _, err := m.Complete("mallory", s.ID, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("complete: %v", err)
	}
	if err := m.Abort("mallory", s.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("abort: %v", err)
	}
	if _, err := m.Get("alice", "../../etc/passwd"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("traversal id: %v", err)
	}
}

func TestUploadCreateValidationAndQuotas(t *testing.T) {
	l := testLimits()
	m, _ := newTestManager(t, l)
	sha := digest([]byte("x"))
	bad := []CreateRequest{
		{OwnerID: "a", Filename: "a.txt", Size: 0, SHA256: sha},
		{OwnerID: "a", Filename: "a.txt", Size: 10, SHA256: "nothex"},
		{OwnerID: "a", Filename: "", Size: 10, SHA256: sha},
		{OwnerID: "", Filename: "a.txt", Size: 10, SHA256: sha},
	}
	for i, r := range bad {
		if _, err := m.Create(r); !errors.Is(err, ErrInvalid) {
			t.Errorf("case %d: %v", i, err)
		}
	}
	if _, err := m.Create(CreateRequest{OwnerID: "a", Filename: "a.txt", Size: l.MaxFileBytes + 1, SHA256: sha}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("too large: %v", err)
	}
	for _, name := range []string{"page.html", "image.svg", "run.exe", "noext", "a.txt.sh"} {
		if _, err := m.Create(CreateRequest{OwnerID: "a", Filename: name, Size: 10, SHA256: sha}); !errors.Is(err, ErrType) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Owner quota (2 MiB) counts open reservations: two 1 MiB sessions fit, a third does not.
	for i := 0; i < 2; i++ {
		if _, err := m.Create(CreateRequest{OwnerID: "a", Filename: "a.txt", Size: 1 << 20, SHA256: sha}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Create(CreateRequest{OwnerID: "a", Filename: "a.txt", Size: 1, SHA256: sha}); !errors.Is(err, ErrQuota) {
		t.Fatalf("owner quota: %v", err)
	}
	// Open-session cap.
	for i := 0; i < l.MaxOpenPerOwner; i++ {
		if _, err := m.Create(CreateRequest{OwnerID: "b", Filename: "a.txt", Size: 1, SHA256: sha}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Create(CreateRequest{OwnerID: "b", Filename: "a.txt", Size: 1, SHA256: sha}); !errors.Is(err, ErrQuota) {
		t.Fatalf("session cap: %v", err)
	}
	// Stored bytes count against the owner quota.
	m.usedBytes = func(o string) int64 {
		if o == "c" {
			return l.OwnerQuotaBytes
		}
		return 0
	}
	if _, err := m.Create(CreateRequest{OwnerID: "c", Filename: "a.txt", Size: 1, SHA256: sha}); !errors.Is(err, ErrQuota) {
		t.Fatalf("stored quota: %v", err)
	}
}

func TestUploadGlobalStagingQuota(t *testing.T) {
	l := testLimits()
	l.StagingQuotaBytes = l.MaxFileBytes
	m, _ := newTestManager(t, l)
	sha := digest([]byte("x"))
	if _, err := m.Create(CreateRequest{OwnerID: "a", Filename: "a.txt", Size: l.MaxFileBytes, SHA256: sha}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Create(CreateRequest{OwnerID: "b", Filename: "a.txt", Size: 1, SHA256: sha}); !errors.Is(err, ErrQuota) {
		t.Fatalf("staging quota: %v", err)
	}
}

func TestUploadWholeFileChecksumAndTypeFailures(t *testing.T) {
	m, _ := newTestManager(t, testLimits())
	content := textContent(1000)
	// Declared digest of different content: parts verify, the whole file does not.
	s, _ := m.Create(CreateRequest{OwnerID: "a", Filename: "a.txt", Size: 1000, SHA256: digest([]byte("other"))})
	upload(t, m, s, content)
	called := false
	fin := func(Assembled) (string, error) { called = true; return "x", nil }
	if _, err := m.Complete("a", s.ID, fin); !errors.Is(err, ErrChecksum) {
		t.Fatalf("checksum: %v", err)
	}
	if called {
		t.Fatal("finalizer called for a corrupt file")
	}
	got, _ := m.Get("a", s.ID)
	if got.State != StateFailed || got.Error == "" {
		t.Fatalf("state: %+v", got)
	}
	if _, err := m.Complete("a", s.ID, fin); !errors.Is(err, ErrConflict) {
		t.Fatalf("complete failed session: %v", err)
	}

	// An ELF binary renamed to .txt is refused by content sniffing.
	elf := append([]byte("\x7fELF\x02\x01\x01\x00"), bytes.Repeat([]byte{0}, 600)...)
	s2, _ := m.Create(CreateRequest{OwnerID: "a", Filename: "readme.txt", Size: int64(len(elf)), SHA256: digest(elf)})
	upload(t, m, s2, elf)
	if _, err := m.Complete("a", s2.ID, fin); !errors.Is(err, ErrType) || called {
		t.Fatalf("disguised binary: %v called=%v", err, called)
	}
	// HTML renamed to .png is refused.
	html := []byte("<!DOCTYPE html><script>alert(1)</script>")
	s3, _ := m.Create(CreateRequest{OwnerID: "a", Filename: "x.png", Size: int64(len(html)), SHA256: digest(html)})
	upload(t, m, s3, html)
	if _, err := m.Complete("a", s3.ID, fin); !errors.Is(err, ErrType) {
		t.Fatalf("disguised html: %v", err)
	}
}

func TestUploadTransientFinalizerFailureAllowsRetry(t *testing.T) {
	m, _ := newTestManager(t, testLimits())
	content := textContent(500)
	s, _ := m.Create(CreateRequest{OwnerID: "a", Filename: "a.md", Size: 500, SHA256: digest(content)})
	upload(t, m, s, content)
	if _, err := m.Complete("a", s.ID, func(Assembled) (string, error) { return "", errors.New("disk full") }); err == nil {
		t.Fatal("expected error")
	}
	got, _ := m.Get("a", s.ID)
	if got.State != StateOpen || len(got.Parts) != 1 {
		t.Fatalf("after transient failure: %+v", got)
	}
	done, err := m.Complete("a", s.ID, func(a Assembled) (string, error) { _ = os.Remove(a.Path); return "f2", nil })
	if err != nil || done.FileID != "f2" {
		t.Fatalf("retry: %v %+v", err, done)
	}
}

func TestUploadAbortExpiryAndRestart(t *testing.T) {
	l := testLimits()
	m, dir := newTestManager(t, l)
	content := textContent(1000)
	s, _ := m.Create(CreateRequest{OwnerID: "a", Filename: "a.txt", Size: 1000, SHA256: digest(content)})
	upload(t, m, s, content)
	if err := m.Abort("a", s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, s.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("abort left staged data")
	}

	s2, _ := m.Create(CreateRequest{OwnerID: "a", Filename: "a.txt", Size: 1000, SHA256: digest(content)})
	upload(t, m, s2, content)
	// Restart: the session and its parts survive; an orphan dir and assembly file do not.
	orphan := filepath.Join(dir, strings.Repeat("ab", 16))
	_ = os.Mkdir(orphan, 0o700)
	_ = os.WriteFile(filepath.Join(dir, strings.Repeat("cd", 16)+".assemble"), []byte("x"), 0o600)
	m2, err := NewManager(dir, l, m.policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := m2.Get("a", s2.ID); err != nil || len(got.Parts) != 1 {
		t.Fatalf("after restart: %v %+v", err, got)
	}
	if _, err := os.Stat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("orphan staging dir survived restart")
	}
	if _, err := os.Stat(filepath.Join(dir, strings.Repeat("cd", 16)+".assemble")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("orphan assembly file survived restart")
	}

	// Expiry: the session disappears for the owner and Sweep reclaims its data.
	m2.now = func() time.Time { return time.Now().Add(l.SessionTTL + time.Second) }
	if _, err := m2.Get("a", s2.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired get: %v", err)
	}
	if n := m2.Sweep(); n != 1 {
		t.Fatalf("swept %d", n)
	}
	if _, err := os.Stat(filepath.Join(dir, s2.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("sweep left staged data")
	}

	// A corrupt index fails closed.
	_ = os.WriteFile(filepath.Join(dir, "sessions.json"), []byte("{not json"), 0o600)
	if _, err := NewManager(dir, l, m.policy, nil); err == nil {
		t.Fatal("corrupt index accepted")
	}
}

// Files that a stopped gateway left half-written go away; everything else in the folder stays.
func TestSweepTemp(t *testing.T) {
	m, dir := newTestManager(t, testLimits())
	content := textContent(1000)
	s, _ := m.Create(CreateRequest{OwnerID: "a", Filename: "a.txt", Size: 1000, SHA256: digest(content)})
	upload(t, m, s, content)
	write := func(name string, age time.Duration) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, time.Now().Add(-age), time.Now().Add(-age)); err != nil {
			t.Fatal(err)
		}
		return p
	}
	var gone, kept []string
	for _, name := range []string{"file-1.tmp", "artifact-23.tmp", "export-4294967295.tmp", "node-delta-456"} {
		gone = append(gone, write(name, 2*time.Hour))
		// Still being written, perhaps by another replica that shares the folder.
		kept = append(kept, write(strings.Replace(name, "-", "-9", 1), time.Minute))
	}
	for _, name := range []string{"file-.tmp", "file-1.tmp.bak", "file-x1.tmp", "file-1", "node-delta-1.tmp", "other-1.tmp", "keep.txt"} {
		kept = append(kept, write(name, 2*time.Hour))
	}
	sub := filepath.Join(dir, "file-77.tmp")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(sub, old, old)
	kept = append(kept, sub, filepath.Join(dir, "sessions.json"), filepath.Join(dir, s.ID))
	if n := m.SweepTemp(); n != len(gone) {
		t.Errorf("removed %d, want %d", n, len(gone))
	}
	for _, p := range gone {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there", filepath.Base(p))
		}
	}
	for _, p := range kept {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s is gone", filepath.Base(p))
		}
	}
	// The same at start.
	left := write("file-5.tmp", 2*time.Hour)
	if _, err := NewManager(dir, testLimits(), m.policy, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(left); !errors.Is(err, os.ErrNotExist) {
		t.Error("a half-written file survived the restart")
	}
}

func TestUploadConcurrentParts(t *testing.T) {
	m, _ := newTestManager(t, testLimits())
	content := textContent(16 * (64 << 10))
	s, _ := m.Create(CreateRequest{OwnerID: "a", Filename: "big.log", Size: int64(len(content)), SHA256: digest(content)})
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for n := 1; n <= s.PartCount; n++ {
		for rep := 0; rep < 2; rep++ { // each part twice, concurrently
			wg.Add(1)
			go func(n int) {
				defer wg.Done()
				off := int64(n-1) * s.PartSize
				part := content[off : off+s.ExpectedPartSize(n)]
				if _, err := m.PutPart("a", s.ID, n, bytes.NewReader(part), digest(part)); err != nil {
					errs <- err
				}
			}(n)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if _, err := m.Complete("a", s.ID, func(a Assembled) (string, error) { _ = os.Remove(a.Path); return "f", nil }); err != nil {
		t.Fatal(err)
	}
}

func TestLimitsAndPolicyValidation(t *testing.T) {
	l := DefaultLimits()
	if err := l.Validate(); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
	l.PartBytes = 1
	if l.Validate() == nil {
		t.Fatal("tiny part accepted")
	}
	l = DefaultLimits()
	l.MaxFileBytes = 1 << 40
	if l.Validate() == nil {
		t.Fatal("file needing >10000 parts accepted")
	}
	if _, err := NewPolicy([]string{"txt", ".PDF"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"html", ".svg", "exe"} {
		if _, err := NewPolicy([]string{bad}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	p, _ := NewPolicy([]string{"png"})
	if _, err := p.Check("a.txt", []byte("hi")); !errors.Is(err, ErrType) {
		t.Fatal("disabled extension accepted")
	}
	png := []byte("\x89PNG\r\n\x1a\n0000")
	if mt, err := p.Check("A.PNG", png); err != nil || mt != "image/png" {
		t.Fatalf("png: %v %s", err, mt)
	}
	if _, err := NewManager("relative/dir", DefaultLimits(), p, nil); err == nil {
		t.Fatal("relative root accepted")
	}
}

// fakeClamd answers one INSTREAM request with reply after reading the whole stream.
func fakeClamd(t *testing.T, reply string, gotBytes *bytes.Buffer) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		cmd := make([]byte, len("zINSTREAM\x00"))
		if _, err := io.ReadFull(c, cmd); err != nil || string(cmd) != "zINSTREAM\x00" {
			return
		}
		for {
			var hdr [4]byte
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(hdr[:])
			if n == 0 {
				break
			}
			if _, err := io.CopyN(gotBytes, c, int64(n)); err != nil {
				return
			}
		}
		_, _ = c.Write([]byte(reply + "\x00"))
	}()
	return "tcp:" + ln.Addr().String()
}

func TestClamdScan(t *testing.T) {
	content := bytes.Repeat([]byte("data"), 20000) // several INSTREAM chunks
	for _, tc := range []struct {
		reply string
		want  Verdict
		sig   string
		err   bool
	}{
		{"stream: OK", VerdictClean, "", false},
		{"stream: Eicar-Signature FOUND", VerdictInfected, "Eicar-Signature", false},
		{"stream: Evil\nInjected FOUND", VerdictInfected, "Evil_Injected", false},
		{"INSTREAM size limit exceeded. ERROR", "", "", true},
		{"garbage", "", "", true},
	} {
		var got bytes.Buffer
		c, err := NewClamd(fakeClamd(t, tc.reply, &got), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		v, sig, err := c.Scan(context.Background(), bytes.NewReader(content))
		if (err != nil) != tc.err || v != tc.want || sig != tc.sig {
			t.Errorf("%q: v=%q sig=%q err=%v", tc.reply, v, sig, err)
		}
		if !tc.err && !bytes.Equal(got.Bytes(), content) {
			t.Errorf("%q: clamd received %d bytes, want %d", tc.reply, got.Len(), len(content))
		}
	}
	for _, bad := range []string{"", "http://x", "unix:relative", "tcp:nohost", "udp:1.2.3.4:5"} {
		if _, err := NewClamd(bad, 0); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	// An unreachable scanner is an error, never "clean".
	c, _ := NewClamd("tcp:127.0.0.1:1", time.Second)
	if v, _, err := c.Scan(context.Background(), bytes.NewReader(content)); err == nil || v == VerdictClean {
		t.Fatalf("unreachable scanner: %v %v", v, err)
	}
}

// TestOwnerUsageAndPurge covers the operator purge: only the named owner's sessions go,
// their staged parts leave the disk, busy sessions are kept and counted, and the usage
// report counts reserved bytes only for sessions that still hold them.
func TestOwnerUsageAndPurge(t *testing.T) {
	m, dir := newTestManager(t, testLimits())
	content := textContent(1000)
	open, _ := m.Create(CreateRequest{OwnerID: "a", Filename: "a.txt", Size: 1000, SHA256: digest(content)})
	upload(t, m, open, content)
	busy, _ := m.Create(CreateRequest{OwnerID: "a", Filename: "b.txt", Size: 500, SHA256: digest(content[:500])})
	done, _ := m.Create(CreateRequest{OwnerID: "a", Filename: "c.txt", Size: 200, SHA256: digest(content[:200])})
	upload(t, m, done, content[:200])
	if _, err := m.Complete("a", done.ID, func(a Assembled) (string, error) { _ = os.Remove(a.Path); return "f", nil }); err != nil {
		t.Fatal(err)
	}
	other, _ := m.Create(CreateRequest{OwnerID: "b", Filename: "d.txt", Size: 300, SHA256: digest(content[:300])})

	// The completed session reserves nothing; open ones reserve their declared size.
	if n, r := m.OwnerUsage("a"); n != 3 || r != 1500 {
		t.Fatalf("usage a: %d sessions %d bytes", n, r)
	}
	if n, r := m.OwnerUsage("nobody"); n != 0 || r != 0 {
		t.Fatalf("usage nobody: %d %d", n, r)
	}

	// A part write in progress makes the session busy: it is kept and reported.
	m.mu.Lock()
	m.sessions[busy.ID].inflight++
	m.mu.Unlock()
	removed, nbusy, err := m.PurgeOwner("a")
	if err != nil || removed != 2 || nbusy != 1 {
		t.Fatalf("purge: removed %d busy %d err %v", removed, nbusy, err)
	}
	if _, err := os.Stat(filepath.Join(dir, open.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("purge left staged parts on disk")
	}
	if _, err := m.Get("a", open.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("purged session still visible: %v", err)
	}
	if _, err := m.Get("a", busy.ID); err != nil {
		t.Fatalf("busy session removed: %v", err)
	}
	if _, err := m.Get("b", other.ID); err != nil {
		t.Fatalf("another owner's session removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, other.ID)); err != nil {
		t.Fatalf("another owner's staging dir removed: %v", err)
	}

	// The purge is persisted: a restart does not bring the sessions back.
	m.mu.Lock()
	m.sessions[busy.ID].inflight--
	m.mu.Unlock()
	if removed, nbusy, err := m.PurgeOwner("a"); err != nil || removed != 1 || nbusy != 0 {
		t.Fatalf("second purge: %d %d %v", removed, nbusy, err)
	}
	m2, err := NewManager(dir, m.limits, m.policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := m2.OwnerUsage("a"); n != 0 {
		t.Fatalf("purged sessions back after restart: %d", n)
	}
	if n, _ := m2.OwnerUsage("b"); n != 1 {
		t.Fatalf("other owner's session lost after restart: %d", n)
	}
}

// AUDIT-SEC-12: patches and source of any project type may be uploaded, as plain text only; programs, pages and scripts
// that something can start by itself may not (CWE-434, CWE-79).
func TestSourceOfAnyProjectIsTextOnly(t *testing.T) {
	p, err := NewPolicy(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"0001-fix.patch", "token.sol", "core.v", "board.dts", "main.tf", "App.swift", "boot.s"} {
		if ct, err := p.Check(name, []byte("diff --git a/x b/x\n")); err != nil || ct != "text/plain; charset=utf-8" {
			t.Errorf("%s: %q %v", name, ct, err)
		}
		for _, head := range []string{"\x7fELF\x02\x01\x01\x00\x00", "<!DOCTYPE html><script>", "<?xml version=\"1.0\"?><svg/>"} {
			if _, err := p.Check(name, []byte(head)); err == nil {
				t.Errorf("%s with other content was accepted", name)
			}
		}
	}
	for _, name := range []string{"a.sh", "a.php", "a.ps1", "a.bat", "a.html", "a.svg", "a.xml", "a.exe"} {
		if p.AllowsName(name) {
			t.Errorf("%s is allowed", name)
		}
	}
}
