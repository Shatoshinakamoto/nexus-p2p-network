package gateway

// buckets_http_test.go -- DSV-04 and DSV-06 over HTTP: whose bucket it is, what a link allows, going on with an upload, and that
// uploaded content cannot run on the gateway's address. The engine has its own tests in the node module (internal/peerhost).

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/bucketstore"
)

type bucketRig struct {
	t        *testing.T
	g        *Gateway
	url, dir string
}

func startBuckets(t *testing.T, mod func(*Config)) *bucketRig {
	t.Helper()
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdminKey = "admin-secret-buckets-test-0123456789"
	cfg.AttachmentDir, cfg.WorkspaceDir, cfg.StateFile = filepath.Join(dir, "attachments"), filepath.Join(dir, "workspaces"), filepath.Join(dir, "state.json")
	cfg.Buckets, cfg.BucketsDir, cfg.BucketsPublic = true, filepath.Join(dir, "buckets"), true
	cfg.BucketsFileMaxMB, cfg.BucketsKeyMaxGB, cfg.BucketsMaxGB = 8, 1, 1
	if mod != nil {
		mod(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	g := New(cfg)
	if err := g.InitErr(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g.Handler())
	t.Cleanup(func() { srv.Close(); g.Close() })
	return &bucketRig{t, g, srv.URL, cfg.BucketsDir}
}

func (b *bucketRig) key(name string) (id, secret string) {
	b.t.Helper()
	k, s, err := b.g.Keys.Create(name, "user", nil, nil)
	if err != nil {
		b.t.Fatal(err)
	}
	return k.ID, s
}

// do sends one request and checks the status. head has pairs of names and values.
func (b *bucketRig) do(want int, key, method, path string, body []byte, head ...string) (*http.Response, []byte) {
	b.t.Helper()
	req, err := http.NewRequest(method, b.url+path, bytes.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	for i := 0; i < len(head); i += 2 {
		req.Header.Set(head[i], head[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	if resp.StatusCode != want {
		b.t.Fatalf("%s %s: got %d %s, want %d", method, path, resp.StatusCode, out, want)
	}
	return resp, out
}

func (b *bucketRig) json(want int, key, method, path, body string) map[string]any {
	b.t.Helper()
	_, out := b.do(want, key, method, path, []byte(body))
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		b.t.Fatalf("%s: %v", out, err)
	}
	return m
}

func TestBucketsOffAndConfig(t *testing.T) {
	b := startBuckets(t, func(c *Config) { c.Buckets = false })
	_, key := b.key("u")
	b.do(401, "", "GET", "/v1/buckets", nil)
	if _, out := b.do(404, key, "GET", "/v1/buckets", nil); !bytes.Contains(out, []byte("buckets_off")) {
		t.Fatalf("%s", out)
	}
	b.do(404, "", "GET", "/v1/bucket-links?t=x", nil)
	for name, mod := range map[string]func(*Config){
		"no folder":       func(c *Config) { c.BucketsDir = "" },
		"relative folder": func(c *Config) { c.BucketsDir = "buckets" },
		"replicas":        func(c *Config) { c.RedisURL = "redis://127.0.0.1:1" },
		"no size":         func(c *Config) { c.BucketsFileMaxMB = 0 },
	} {
		c := DefaultConfig()
		c.Buckets, c.BucketsDir, c.BucketsFileMaxMB, c.BucketsKeyMaxGB, c.BucketsMaxGB = true, t.TempDir(), 1, 1, 1 // absolute on every system
		if validBucketsConfig(&c) != nil {
			t.Fatal("a good config was refused")
		}
		mod(&c)
		if validBucketsConfig(&c) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestBucketsFilesAndOwners(t *testing.T) {
	b := startBuckets(t, nil)
	_, ann := b.key("ann")
	_, bob := b.key("bob")
	b.do(201, ann, "POST", "/v1/buckets", []byte(`{"name":"photos"}`))
	b.do(409, ann, "POST", "/v1/buckets", []byte(`{"name":"photos"}`))
	b.do(400, ann, "POST", "/v1/buckets", []byte(`{"name":"../x"}`))
	b.do(201, bob, "POST", "/v1/buckets", []byte(`{"name":"photos"}`)) // names are per key

	body := bytes.Repeat([]byte("0123456789abcdef"), 200_000) // 3.2 MB: four blocks
	resp, out := b.do(201, ann, "PUT", "/v1/buckets/photos/files/2026/ä b.txt", body, "Content-Type", "text/plain")
	sum := sha256.Sum256(body)
	if !bytes.Contains(out, []byte(hex.EncodeToString(sum[:]))) {
		t.Fatalf("no hash in %s", out)
	}
	resp, out = b.do(200, ann, "GET", "/v1/buckets/photos/files/2026/ä b.txt", nil)
	if !bytes.Equal(out, body) || resp.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("wrong content or headers %v", resp.Header)
	}
	if _, out = b.do(206, ann, "GET", "/v1/buckets/photos/files/2026/ä b.txt", nil, "Range", "bytes=1048550-1048580"); !bytes.Equal(out, body[1048550:1048581]) {
		t.Fatal("wrong range")
	}
	b.do(304, ann, "GET", "/v1/buckets/photos/files/2026/ä b.txt", nil, "If-None-Match", resp.Header.Get("ETag"))
	b.do(409, ann, "PUT", "/v1/buckets/photos/files/2026/ä b.txt", []byte("x"), "If-None-Match", "*")

	// SECURITY: another key's files are not there, in reading, writing, listing and deleting (OWASP API1).
	b.do(404, bob, "GET", "/v1/buckets/photos/files/2026/ä b.txt", nil)
	b.do(404, bob, "DELETE", "/v1/buckets/photos/files/2026/ä b.txt", nil)
	if m := b.json(200, bob, "GET", "/v1/buckets/photos/files", ""); len(m["files"].([]any)) != 0 {
		t.Fatalf("%v", m)
	}
	m := b.json(200, ann, "GET", "/v1/buckets/photos/files?folders=true", "")
	if len(m["files"].([]any)) != 0 || m["folders"].([]any)[0] != "2026/" {
		t.Fatalf("%v", m)
	}
	for _, bad := range []string{"%2e%2e/x", "a//b", "a%5cb", "a%00b", "%2fetc"} {
		b.do(400, ann, "PUT", "/v1/buckets/photos/files/"+bad, []byte("x"))
	}
	b.do(413, ann, "PUT", "/v1/buckets/photos/files/big", make([]byte, 9<<20))

	// No name and no content is readable in the folder.
	if err := filepath.WalkDir(b.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Base(filepath.Dir(p)) != "blocks" {
			return err
		}
		if raw, err := os.ReadFile(p); err != nil || bytes.Contains(raw, []byte("0123456789abcdef")) {
			t.Errorf("%s holds plain content (%v)", p, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	b.do(409, ann, "DELETE", "/v1/buckets/photos", nil)
	b.do(200, ann, "DELETE", "/v1/buckets/photos?force=true", nil)
	b.do(404, ann, "GET", "/v1/buckets/photos", nil)
	if n := b.json(200, ann, "GET", "/v1/buckets", "")["used_bytes"].(float64); n != 0 {
		t.Fatalf("%v bytes still counted", n)
	}
}

func TestBucketsNeverShowActiveContent(t *testing.T) {
	b := startBuckets(t, nil)
	_, key := b.key("u")
	id := b.json(201, key, "POST", "/v1/buckets", `{"name":"web","public":true}`)["id"].(string)
	for name, want := range map[string]string{"a.html": "attachment", "a.svg": "attachment", "a.pdf": "attachment", "a.png": "inline", "a.txt": "inline"} {
		b.do(201, key, "PUT", "/v1/buckets/web/files/"+name, []byte("<script>alert(1)</script>"))
		resp, _ := b.do(200, "", "GET", "/v1/bucket-public/"+id+"/"+name, nil)
		if got := resp.Header.Get("Content-Disposition"); !strings.HasPrefix(got, want) {
			t.Errorf("%s: %q", name, got)
		}
		if resp.Header.Get("Access-Control-Allow-Origin") != "*" || resp.Header.Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s: wrong CORS %v", name, resp.Header)
		}
	}
	// A type sent by the uploader cannot add a header, and a private route is closed to other sites.
	b.do(201, key, "PUT", "/v1/buckets/web/files/x", []byte("x"), "Content-Type", "image/png; a=\"b\"")
	if resp, _ := b.do(200, key, "GET", "/v1/buckets/web/files/x", nil); resp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Error("a route with a key is open to other sites")
	}
	b.do(200, key, "PATCH", "/v1/buckets/web", []byte(`{"public":false}`))
	b.do(404, "", "GET", "/v1/bucket-public/"+id+"/a.png", nil)
	off := startBuckets(t, func(c *Config) { c.BucketsPublic = false })
	_, k2 := off.key("u")
	off.do(403, k2, "POST", "/v1/buckets", []byte(`{"name":"web","public":true}`))
}

func TestBucketLinks(t *testing.T) {
	b := startBuckets(t, nil)
	keyID, key := b.key("u")
	b.do(201, key, "POST", "/v1/buckets", []byte(`{"name":"docs"}`))
	b.do(201, key, "PUT", "/v1/buckets/docs/files/a.txt", []byte("hello"))
	link := func(body string) string {
		return b.json(200, key, "POST", "/v1/buckets/docs/links", body)["path"].(string)
	}
	get := link(`{"file":"a.txt"}`)
	if _, out := b.do(200, "", "GET", get, nil); string(out) != "hello" {
		t.Fatalf("%s", out)
	}
	b.do(405, "", "PUT", get, []byte("x")) // one action only
	b.do(403, "", "GET", get[:len(get)-3]+"AAA", nil)
	b.do(403, "", "GET", "/v1/bucket-links?t="+strings.Repeat("A", 9000), nil)
	b.do(400, key, "POST", "/v1/buckets/docs/links", []byte(`{"file":"a.txt","expires_in":604801}`))

	put := link(`{"file":"in/new.bin","method":"PUT","max_bytes":4}`)
	b.do(413, "", "PUT", put, []byte("12345"))
	b.do(201, "", "PUT", put, []byte("1234"))
	b.do(409, "", "PUT", put, []byte("9999")) // it does not replace unless it says so
	b.do(405, "", "GET", put, nil)
	b.do(204, "", "OPTIONS", put, nil)

	b.do(200, key, "DELETE", "/v1/buckets/docs/links", nil)
	b.do(403, "", "GET", get, nil)
	get = link(`{"file":"a.txt"}`)
	b.do(200, "", "GET", get, nil)
	b.g.Keys.Delete(keyID)
	b.do(403, "", "GET", get, nil) // the key is gone, and so is what it allowed
}

func TestBucketResumableUpload(t *testing.T) {
	b := startBuckets(t, nil)
	_, key := b.key("u")
	b.do(201, key, "POST", "/v1/buckets", []byte(`{"name":"video"}`))
	body := bytes.Repeat([]byte("nexus!"), 500_000) // 3 MB
	size := strconv.Itoa(len(body))
	meta := "filename " + base64.StdEncoding.EncodeToString([]byte("clips/a.mp4")) + ",filetype " + base64.StdEncoding.EncodeToString([]byte("video/mp4"))
	b.do(412, key, "POST", "/v1/buckets/video/uploads", nil, "Upload-Length", size)
	resp, _ := b.do(201, key, "POST", "/v1/buckets/video/uploads", nil, "Tus-Resumable", "1.0.0", "Upload-Length", size, "Upload-Metadata", meta)
	loc := resp.Header.Get("Location")
	patch := func(want int, off int, part []byte) *http.Response {
		r, _ := b.do(want, "", "PATCH", loc, part, "Tus-Resumable", "1.0.0", "Upload-Offset", strconv.Itoa(off), "Content-Type", "application/offset+octet-stream")
		return r
	}
	patch(400, 0, body[:100])     // too small to keep
	patch(409, 5, body[:2000000]) // wrong place
	got := patch(204, 0, body[:1500000]).Header.Get("Upload-Offset")
	if got != strconv.Itoa(bucketstore.UploadStep) {
		t.Fatalf("offset %s", got)
	}
	resp, _ = b.do(200, "", "HEAD", loc, nil, "Tus-Resumable", "1.0.0")
	if resp.Header.Get("Upload-Offset") != got || resp.Header.Get("Upload-Length") != size {
		t.Fatalf("%v", resp.Header)
	}
	b.do(404, key, "GET", "/v1/buckets/video/files/clips/a.mp4", nil) // not there before it is complete
	patch(413, bucketstore.UploadStep, body)
	if got = patch(204, bucketstore.UploadStep, body[bucketstore.UploadStep:]).Header.Get("Upload-Offset"); got != size {
		t.Fatalf("offset %s", got)
	}
	resp, out := b.do(200, key, "GET", "/v1/buckets/video/files/clips/a.mp4", nil)
	sum := sha256.Sum256(body)
	if !bytes.Equal(out, body) || resp.Header.Get("ETag") != `"`+hex.EncodeToString(sum[:])+`"` || resp.Header.Get("Content-Type") != "video/mp4" {
		t.Fatalf("wrong file %v", resp.Header)
	}
	b.do(404, "", "HEAD", loc, nil, "Tus-Resumable", "1.0.0")

	// With a signed link a browser can do the same without a key, for that one name.
	put := b.json(200, key, "POST", "/v1/buckets/video/links", `{"file":"clips/b.mp4","method":"PUT"}`)["path"].(string)
	resp, _ = b.do(201, "", "POST", put, nil, "Tus-Resumable", "1.0.0", "Upload-Length", "3", "Upload-Metadata", meta)
	loc = resp.Header.Get("Location")
	patch(204, 0, []byte("abc"))
	if _, out = b.do(200, key, "GET", "/v1/buckets/video/files/clips/b.mp4", nil); string(out) != "abc" {
		t.Fatalf("%s", out)
	}
	resp, _ = b.do(201, key, "POST", "/v1/buckets/video/uploads", nil, "Tus-Resumable", "1.0.0", "Upload-Length", size, "Upload-Metadata", meta)
	loc = resp.Header.Get("Location")
	b.do(204, "", "DELETE", loc, nil, "Tus-Resumable", "1.0.0")
	b.do(404, "", "HEAD", loc, nil, "Tus-Resumable", "1.0.0")
}

func TestBucketsAdmin(t *testing.T) {
	b := startBuckets(t, nil)
	keyID, key := b.key("u")
	id := b.json(201, key, "POST", "/v1/buckets", `{"name":"a"}`)["id"].(string)
	b.do(201, key, "PUT", "/v1/buckets/a/files/secret-name.txt", []byte("x"))
	b.do(403, key, "GET", "/v1/admin/buckets", nil)
	_, out := b.do(200, b.g.Cfg.AdminKey, "GET", "/v1/admin/buckets", nil)
	if !bytes.Contains(out, []byte(keyID)) || bytes.Contains(out, []byte("secret-name")) {
		t.Fatalf("%s", out)
	}
	b.do(403, key, "DELETE", "/v1/admin/buckets/"+id, nil)
	b.do(200, b.g.Cfg.AdminKey, "DELETE", "/v1/admin/buckets/"+id, nil)
	b.do(404, key, "GET", "/v1/buckets/a", nil)
}

// SECURITY: what a link or a key began ends with it (CWE-613), and a link has a small share of the transfers (CWE-400).
func TestBucketUploadsEndWithLinkAndKey(t *testing.T) {
	b := startBuckets(t, nil)
	keyID, key := b.key("u")
	id := b.json(201, key, "POST", "/v1/buckets", `{"name":"in"}`)["id"].(string)
	link := func() string {
		return b.json(200, key, "POST", "/v1/buckets/in/links", `{"file":"a","method":"PUT","max_bytes":5}`)["path"].(string)
	}
	start := func(want int, key, path string) string {
		r, _ := b.do(want, key, "POST", path, nil, "Tus-Resumable", "1.0.0", "Upload-Length", "3", "Upload-Metadata", "name "+base64.StdEncoding.EncodeToString([]byte("k")))
		return r.Header.Get("Location")
	}
	patch := func(want int, loc string) {
		b.do(want, "", "PATCH", loc, []byte("abc"), "Tus-Resumable", "1.0.0", "Upload-Offset", "0", "Content-Type", "application/offset+octet-stream")
	}
	l := link()
	first := start(201, "", l)
	second := start(201, "", l) // the page was loaded again: the newest start counts
	patch(404, first)
	b.do(200, key, "DELETE", "/v1/buckets/in/links", nil)
	patch(404, second)
	b.do(403, "", "POST", l, nil, "Tus-Resumable", "1.0.0", "Upload-Length", "3")
	byLink, byKey := start(201, "", link()), start(201, key, "/v1/buckets/in/uploads")
	b.g.Keys.Delete(keyID)
	patch(404, byLink)
	patch(404, byKey)
	if p, err := b.g.buckets.store.Files(id, "", "", false, 10); err != nil || len(p.Files) != 0 {
		t.Fatalf("%+v %v", p, err)
	}

	s := b.g.buckets
	var free []func()
	take := func(owner, link string, n, want int) {
		t.Helper()
		got := 0
		for range n {
			if f, e := s.slot(owner, link); e == nil {
				got, free = got+1, append(free, f)
			}
		}
		if got != want {
			t.Errorf("%s %q got %d places, want %d", owner, link, got, want)
		}
	}
	take("a", "x", 10, bucketLinkMax)
	take("a", "", 999, bucketOwnerMax-bucketLinkMax)
	take("b", "", 999, bucketOwnerMax)
	take("c", "", 1, 0)
	for _, f := range free {
		f()
	}
	if s.all != 0 || len(s.by) != 0 {
		t.Errorf("%d %v", s.all, s.by)
	}
}
