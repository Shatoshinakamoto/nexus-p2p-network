package gateway

// shared_files_test.go -- shared upload storage (shared_files.go, GATEWAY_UPLOAD_SHARED, PRC-A-02 / PRC-B-09): two
// replicas on one attachment directory (standing for a ReadWriteMany volume) and one Redis (miniredis).
//
// Security coverage: an upload session started on one replica is continued, completed and downloaded on the other,
// with the owner checks intact (CWE-639); concurrent writes on both replicas lose no index update (CWE-362); the
// Redis lock is released and renewed only by its holder and a lost lock is reported (CWE-367); config refuses the
// switch without Redis (fail closed, CWE-636); a replica that cannot reach Redis answers busy instead of writing.

import (
	"bytes"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/sharedindex"
)

// sharedUploadPair starts replicas A and B on one attachment directory with GATEWAY_UPLOAD_SHARED.
func sharedUploadPair(t *testing.T) (*miniredis.Miniredis, *env, *env) {
	t.Helper()
	mr := miniredis.RunT(t)
	dir := t.TempDir()
	start := func() *env {
		e, _ := uploadTestEnv(t, func(c *Config) { c.AttachmentDir = dir })
		e.gw.Cfg.UploadShared = true // after Validate: the test passes its own Redis client, not a URL
		// The replica started local; switch it the way UseSharedState does at start.
		if err := e.gw.UseSharedState(sharedClient(t, mr)); err != nil {
			t.Fatal(err)
		}
		return e
	}
	return mr, start(), start()
}

func TestSharedUploadsAcrossReplicas(t *testing.T) {
	_, a, b := sharedUploadPair(t)
	key := a.userKey(-1)                                              // shared API keys: valid on both replicas
	content := []byte(strings.Repeat("shared volume upload\n", 8000)) // ~164 KiB, 3 parts of 64 KiB
	cr := a.call("POST", "/v1/uploads", key, Map{"filename": "notes.txt", "bytes": len(content), "sha256": sha256Hex(content)})
	if cr.status != 201 {
		t.Fatalf("create on A: %d %s", cr.status, cr.text)
	}
	id := cr.json["id"].(string)
	ps := int(cr.json["part_size"].(float64))
	for n, off := 1, 0; off < len(content); n, off = n+1, off+ps {
		end := min(off+ps, len(content))
		e := a
		if n%2 == 0 {
			e = b
		}
		if r := putPart(t, e, key, id, n, content[off:end], sha256Hex(content[off:end])); r.status != 200 {
			t.Fatalf("part %d: %d %s", n, r.status, r.text)
		}
	}
	if g := b.call("GET", "/v1/uploads/"+id, key, nil); g.status != 200 {
		t.Fatalf("inspect on B: %d %s", g.status, g.text)
	}
	done := b.call("POST", "/v1/uploads/"+id+"/complete", key, nil)
	if done.status != 200 {
		t.Fatalf("complete on B: %d %s", done.status, done.text)
	}
	fid, _ := done.json["file_id"].(string)
	if fid == "" {
		t.Fatalf("no file id: %s", done.text)
	}
	// The file is listed and downloadable on A, byte for byte.
	dl := a.call("GET", "/v1/files/"+fid+"/content", key, nil)
	eq(t, dl.status, 200, dl.text)
	if dl.text != string(content) {
		t.Fatalf("A served %d bytes, want %d", len(dl.text), len(content))
	}
	// Another key gets 404 on both replicas (CWE-639).
	other := b.userKey(-1)
	if r := a.call("GET", "/v1/files/"+fid+"/content", other, nil); r.status != 404 {
		t.Fatalf("foreign download on A: %d", r.status)
	}
	if r := b.call("GET", "/v1/uploads/"+id, other, nil); r.status != 404 {
		t.Fatalf("foreign inspect on B: %d", r.status)
	}
	// Delete on B: gone on A.
	if r := b.call("DELETE", "/v1/files/"+fid, key, nil); r.status != 200 && r.status != 204 {
		t.Fatalf("delete on B: %d %s", r.status, r.text)
	}
	if r := a.call("GET", "/v1/files/"+fid+"/content", key, nil); r.status != 404 {
		t.Fatalf("A still serves a file B deleted: %d", r.status)
	}
}

func TestSharedUploadsNoLostUpdates(t *testing.T) {
	_, a, b := sharedUploadPair(t)
	keys := make([]string, 8)
	for i := range keys {
		keys[i] = a.userKey(-1)
	}
	var wg sync.WaitGroup
	fail := make(chan string, 32)
	for i, k := range keys {
		for _, e := range []*env{a, b} {
			wg.Add(1)
			go func(e *env, k string, i int) {
				defer wg.Done()
				var buf bytes.Buffer
				mw := multipart.NewWriter(&buf)
				fw, _ := mw.CreateFormFile("file", "f.txt")
				_, _ = fw.Write([]byte{byte('a' + i), '\n'})
				_ = mw.Close()
				req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/v1/files", &buf)
				req.Header.Set("Authorization", "Bearer "+k)
				req.Header.Set("Content-Type", mw.FormDataContentType())
				r, err := http.DefaultClient.Do(req)
				if err != nil {
					fail <- err.Error()
					return
				}
				raw, _ := io.ReadAll(r.Body)
				r.Body.Close()
				if r.StatusCode != 201 {
					fail <- string(raw)
				}
			}(e, k, i)
		}
	}
	wg.Wait()
	close(fail)
	for f := range fail {
		t.Fatalf("upload failed: %s", f)
	}
	for _, e := range []*env{a, b} {
		for _, k := range keys {
			l := e.call("GET", "/v1/files", k, nil)
			if d, _ := l.json["data"].([]any); len(d) != 2 {
				t.Fatalf("a replica lists %d of 2 files for a key: index updates were lost (%s)", len(d), l.text)
			}
		}
	}
}

func TestSharedIndexRedisLock(t *testing.T) {
	mr := miniredis.RunT(t)
	s := sharedClient(t, mr)
	c := newRedisIndexCoord(s, "uploads")
	c.wait = 200 * time.Millisecond
	h, err := c.Lock()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Check(); err != nil {
		t.Fatalf("fresh lock: %v", err)
	}
	// A second holder waits, then gives up (bounded wait, CWE-400).
	if _, err := c.Lock(); !errors.Is(err, sharedindex.ErrUnavailable) {
		t.Fatalf("second lock: %v", err)
	}
	if v, _ := h.Bump(); v != 1 {
		t.Fatalf("version %d", v)
	}
	// The lock expired and another replica took it: Check reports it lost, Release leaves the other's lock.
	mr.Set(c.lock, "someone-else")
	if err := h.Check(); !errors.Is(err, sharedindex.ErrLockLost) {
		t.Fatalf("lost lock: %v", err)
	}
	h.Release()
	if v, _ := mr.Get(c.lock); v != "someone-else" {
		t.Fatal("Release deleted another replica's lock")
	}
	mr.Del(c.lock)
	// Renewal keeps a long-held lock alive past its TTL.
	c = newRedisIndexCoord(s, "attachments") // a fresh coordinator: the first holder's renewal reads its own
	c.ttl, c.renewPeriod, c.wait = 300*time.Millisecond, 50*time.Millisecond, 200*time.Millisecond
	h2, err := c.Lock()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		time.Sleep(100 * time.Millisecond)
		mr.FastForward(100 * time.Millisecond)
	}
	if err := h2.Check(); err != nil {
		t.Fatalf("renewed lock lost: %v", err)
	}
	h2.Release()
	// Redis down: fail closed.
	mr.Close()
	if _, err := c.Lock(); !errors.Is(err, sharedindex.ErrUnavailable) {
		t.Fatalf("lock without Redis: %v", err)
	}
	if _, err := c.Version(); !errors.Is(err, sharedindex.ErrUnavailable) {
		t.Fatalf("version without Redis: %v", err)
	}
}

func TestSharedUploadsConfig(t *testing.T) {
	c := DefaultConfig()
	c.AdminKey, c.SigningKey = adminKey, signKey
	c.UploadShared = true
	if err := c.Validate(); err == nil {
		t.Fatal("GATEWAY_UPLOAD_SHARED accepted without GATEWAY_REDIS_URL")
	}
	env := map[string]string{"GATEWAY_UPLOAD_SHARED": "on", "GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_SIGNING_KEY": signKey}
	if _, err := ConfigFromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("GATEWAY_UPLOAD_SHARED=on accepted from the environment without GATEWAY_REDIS_URL")
	}
}
