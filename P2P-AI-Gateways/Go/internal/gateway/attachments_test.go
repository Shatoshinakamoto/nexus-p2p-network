package gateway

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testUploadEnv(t *testing.T) (e *env, key string, dir string) {
	t.Helper()
	dir = t.TempDir()
	e = setup(t, func(c *Config) {
		c.AttachmentDir = dir
		c.MaxAttachmentBytes = 1 << 20
	})
	key = e.userKey(1)
	return
}

func makeMultipart(t *testing.T, field, filename string, content []byte) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile(field, filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf, mw.FormDataContentType()
}

func TestAttachmentLifecycle(t *testing.T) {
	e, key, _ := testUploadEnv(t)
	content := []byte("hello attachments")
	body, ct := makeMultipart(t, "file", "notes.txt", content)
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+"/v1/files", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", ct)
	req.Header.Set("X-Session-Id", "abc123")
	respReq, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer respReq.Body.Close()
	raw, _ := io.ReadAll(respReq.Body)
	var created Map
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatalf("upload decode: %v", err)
	}
	if respReq.StatusCode != http.StatusCreated {
		t.Fatalf("upload status %d: %s", respReq.StatusCode, raw)
	}
	id := created["id"].(string)
	if created["filename"] != "notes.txt" {
		t.Fatalf("filename = %v", created["filename"])
	}
	if created["bytes"] != float64(len(content)) {
		t.Fatalf("bytes = %v", created["bytes"])
	}
	h := sha256.Sum256(content)
	if created["sha256"] != hex.EncodeToString(h[:]) {
		t.Fatalf("sha = %v", created["sha256"])
	}
	filePath := filepath.Join(e.gw.AttachmentStore.root, id)
	if _, err := os.Stat(filePath); err != nil {
		t.Fatalf("content file missing: %v", err)
	}

	list := e.call(http.MethodGet, "/v1/files", key, nil)
	if list.status != 200 || len(list.json["data"].([]any)) != 1 {
		t.Fatalf("list = %d %v", list.status, list.text)
	}
	got := e.call(http.MethodGet, "/v1/files/"+id, key, nil)
	if got.status != 200 || got.json["id"] != id {
		t.Fatalf("get = %d %s", got.status, got.text)
	}
	dl := e.call(http.MethodGet, "/v1/files/"+id+"/content", key, nil)
	if dl.status != 200 || dl.text != string(content) {
		t.Fatalf("content = %d %s", dl.status, dl.text)
	}
	if got := dl.h.Get("Content-Disposition"); dl.status == http.StatusOK && got == "" {
		t.Fatal("missing content-disposition")
	}

	other := e.userKey(2)
	if got := e.call(http.MethodGet, "/v1/files/"+id, other, nil); got.status != http.StatusNotFound {
		t.Fatalf("cross-owner get status %d", got.status)
	}
	if got := e.call(http.MethodGet, "/v1/files/"+id+"/content", other, nil); got.status != http.StatusNotFound {
		t.Fatalf("cross-owner content status %d", got.status)
	}
	drop := e.call(http.MethodDelete, "/v1/files/"+id, key, nil)
	if drop.status != http.StatusOK || drop.json["deleted"] != true {
		t.Fatalf("delete = %d %s", drop.status, drop.text)
	}
	if got := e.call(http.MethodGet, "/v1/files/"+id, key, nil); got.status != http.StatusNotFound {
		t.Fatalf("get after delete status %d", got.status)
	}
}

func TestAttachmentLimits(t *testing.T) {
	e, key, _ := testUploadEnv(t)
	if got := e.call(http.MethodGet, "/v1/files", key[:0], nil); got.status != http.StatusUnauthorized {
		t.Fatalf("unauthorized metadata status %d", got.status)
	}
	oversized := bytes.Repeat([]byte("x"), int(e.gw.Cfg.MaxAttachmentBytes)+1024)
	body, ct := makeMultipart(t, "file", "big.txt", oversized)
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/v1/files", body)
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", ct)
	respReq, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	respReq.Body.Close()
	if respReq.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize upload status %d", respReq.StatusCode)
	}
}
func TestChatWithAttachmentResolves(t *testing.T) {
	e := setup(t, func(c *Config) { c.AttachmentDir = t.TempDir(); c.MaxAttachmentBytes = 1 << 20 })
	key := e.userKey(1000) // 1000 not 1: the pre-dispatch cap check (caps.go) refuses a request whose estimate cannot fit
	content := []byte("attachment report")
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, _ := mw.CreateFormFile("file", "report.txt")
	part.Write(content)
	mw.Close()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/v1/files", &buf)
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	respReq, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer respReq.Body.Close()
	raw, _ := io.ReadAll(respReq.Body)
	var up Map
	if err := json.Unmarshal(raw, &up); err != nil || respReq.StatusCode != http.StatusCreated {
		t.Fatalf("upload failed: %d %s", respReq.StatusCode, raw)
	}
	id := up["id"].(string)
	m := e.addNode("a", 24, nil)
	r := e.call(http.MethodPost, "/v1/chat/completions", key, Map{"model": "m", "messages": []any{Map{"role": "user", "content": "use attachment"}},
		"attachments": []any{id}, "stream": false})
	if r.status != http.StatusOK {
		t.Fatalf("chat attachments: %d %s", r.status, r.text)
	}
	if m.lastBody == nil || m.lastBody["files"] == nil {
		t.Fatalf("node body missing files: %#v", m.lastBody)
	}
	fs := m.lastBody["files"].([]any)
	if len(fs) != 1 {
		t.Fatalf("attached files len = %d", len(fs))
	}
	fm := fs[0].(Map)
	gb := fm["gzip_b64"].(string)
	// The node always unpacks gzip_b64 (P2P-AI-Nodes executor.go), so the content must be packed at any size.
	zr, err := gzip.NewReader(base64.NewDecoder(base64.StdEncoding, strings.NewReader(gb)))
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) != string(content) {
		t.Fatalf("file body = %q", string(data))
	}
}
func TestAttachmentFilenameSafety(t *testing.T) {
	e, key, dir := testUploadEnv(t)
	content := []byte("safe")
	body, ct := makeMultipart(t, "file", `..\..\evil?.txt`, content)
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/v1/files", body)
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", ct)
	respReq, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer respReq.Body.Close()
	raw, _ := io.ReadAll(respReq.Body)
	var created Map
	if err := json.Unmarshal(raw, &created); err != nil || respReq.StatusCode != http.StatusCreated {
		t.Fatalf("upload failed: %d %s", respReq.StatusCode, raw)
	}
	if strings.HasPrefix(created["filename"].(string), "..") {
		t.Fatalf("unsafe display name retained: %v", created["filename"])
	}
	if id := created["id"].(string); strings.Contains(filepath.Join(dir, id), "..") {
		t.Fatal("storage path is not ID-scoped")
	}
}

var _ = fmt.Sprintf
