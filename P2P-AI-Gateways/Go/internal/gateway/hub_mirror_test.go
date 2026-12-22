// File: P2P-AI-Gateways/Go/internal/gateway/hub_mirror_test.go
// Purpose: CSH-14 hub package mirrors: an admin uploads the CAR that nexus-engine's `nexus-share` packed for a listed
// item; the gateway verifies every block, the signed root and completeness before mirroring, serves it back (readers
// re-import and find it complete), refuses non-admins, wrong or truncated CARs, pointer-only listings and licences
// that may not be copied, survives a restart, and drops the bytes with the listing.
// Security exercised: CWE-345, CWE-285, CWE-400, CWE-409, NIST SI-7, NIST AC-3.
package gateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

func mirrorEnv(t *testing.T, dir string) *env {
	t.Helper()
	return setup(t, func(c *Config) {
		c.Fabric = defaultFabric()
		c.Fabric.Hub, c.Fabric.HubDir = "on", dir
		c.Fabric.HubMirror, c.Fabric.HubMirrorMaxGB = "on", 1
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
	})
}

func storeVector(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../../../P2P-AI-Nodes/Go/sharestore/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func putCAR(t *testing.T, e *env, cid, key string, body []byte) resp {
	t.Helper()
	return e.callRaw("PUT", "/v1/hub/listings/"+cid+"/car", body, "Authorization", "Bearer "+key,
		"Content-Type", "application/vnd.ipld.car")
}

func getCAR(t *testing.T, e *env, cid, key string) (int, string, []byte) {
	t.Helper()
	req, _ := http.NewRequest("GET", e.srv.URL+"/v1/hub/listings/"+cid+"/car", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, r.Header.Get("Content-Type"), b
}

func TestHubMirror(t *testing.T) {
	dir := t.TempDir()
	e := mirrorEnv(t, dir)
	k := e.userKey(-1)
	m := string(storeVector(t, "manifest.json"))
	car := storeVector(t, "content.car")
	cid := sharepkg.CIDOf([]byte(m))
	if r := putCAR(t, e, cid, adminKey, car); r.status != 404 {
		t.Fatalf("unlisted: %d %s", r.status, r.text)
	}
	if r := e.call("POST", "/v1/hub/listings", k, Map{"manifest": m}); r.status != 201 {
		t.Fatalf("list: %d %s", r.status, r.text)
	}
	if r := putCAR(t, e, cid, k, car); r.status != 403 {
		t.Fatalf("non-admin upload: %d", r.status)
	}
	if r := putCAR(t, e, cid, adminKey, car[:len(car)-200]); r.status != 400 {
		t.Fatalf("truncated CAR: %d %s", r.status, r.text)
	}
	bad := bytes.Clone(car)
	bad[len(bad)-10] ^= 0x55
	if r := putCAR(t, e, cid, adminKey, bad); r.status != 400 {
		t.Fatalf("tampered CAR: %d %s", r.status, r.text)
	}
	if s, _, _ := getCAR(t, e, cid, k); s != 404 {
		t.Fatalf("not mirrored yet: %d", s)
	}
	if r := putCAR(t, e, cid, adminKey, car); r.status != 200 || r.json["mirrored"] != true {
		t.Fatalf("mirror: %d %s", r.status, r.text)
	}
	if r := putCAR(t, e, cid, adminKey, car); r.status != 200 {
		t.Fatalf("again: %d", r.status)
	}
	check := func(e *env) {
		t.Helper()
		s, ct, b := getCAR(t, e, cid, k)
		if s != 200 || ct != "application/vnd.ipld.car;version=1;order=dfs;dups=n" {
			t.Fatalf("get: %d %s", s, ct)
		}
		st, err := sharestore.Open(t.TempDir(), 1<<30)
		if err != nil {
			t.Fatal(err)
		}
		root, _, err := sharestore.ImportCAR(st, bytes.NewReader(b), sharestore.ReadLimits{MaxTotalBytes: 1 << 26, MaxBlocks: 10000})
		if err != nil || root.String() != "bafybeigcnoeotuv54sw4g6phzjypyqton3lhlxyewruy2te3idg5lbq5da" {
			t.Fatalf("re-import: %v %v", root, err)
		}
		if miss, err := sharestore.Missing(st, root, 10000); err != nil || len(miss) != 0 {
			t.Fatalf("served CAR incomplete: %v %d", err, len(miss))
		}
		v := e.call("GET", "/v1/hub/listings/"+cid, k, nil)
		if v.status != 200 || v.json["mirrored"] != true {
			t.Fatalf("view: %s", v.text)
		}
	}
	check(e)
	// Restart: the mirror index is reloaded and re-checked.
	e.srv.Close()
	e2 := mirrorEnv(t, dir)
	k = e2.userKey(-1)
	check(e2)
	// Deleting the listing drops the mirror.
	if r := e2.call("DELETE", "/v1/hub/listings/"+cid, adminKey, nil); r.status != 200 {
		t.Fatalf("delete listing: %d %s", r.status, r.text)
	}
	if got := e2.gw.share.mirror.mirroredList(); len(got) != 0 {
		t.Fatalf("mirror kept after delete: %v", got)
	}
	if n := e2.gw.share.mirror.store.Used(); n != 0 {
		t.Fatalf("blocks kept after delete: %d", n)
	}
}

func TestHubMirrorRefusals(t *testing.T) {
	e := mirrorEnv(t, t.TempDir())
	k := e.userKey(-1)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	po := goShare(t, ed, "prompt", "pointer", "1.0.0", func(m map[string]any) { m["pointer_only"] = true })
	if r := e.call("POST", "/v1/hub/listings", k, Map{"manifest": po}); r.status != 201 {
		t.Fatalf("list: %d %s", r.status, r.text)
	}
	if r := putCAR(t, e, sharepkg.CIDOf([]byte(po)), adminKey, []byte("x")); r.status != 409 {
		t.Fatalf("pointer-only: %d %s", r.status, r.text)
	}
	if r := e.call("DELETE", "/v1/hub/listings/"+sharepkg.CIDOf([]byte(po))+"/car", k, nil); r.status != 403 {
		t.Fatalf("non-admin delete: %d", r.status)
	}
	for _, c := range []struct {
		kind, spdx string
		ok         bool
	}{
		{"prompt", "LicenseRef-anything", true},
		{"model", "Apache-2.0", true},
		{"model", "NOASSERTION", false},
		{"dataset", "LicenseRef-made-up", false},
	} {
		if err := mirrorLicenceOK(c.kind, c.spdx, false); (err == nil) != c.ok {
			t.Fatalf("%s %s: %v", c.kind, c.spdx, err)
		}
	}
	// Mirrors off: the route answers 404.
	off := shareHubEnv(t, t.TempDir(), false)
	if r := putCAR(t, off, sharepkg.CIDOf([]byte(po)), adminKey, []byte("x")); r.status != 404 {
		t.Fatalf("mirrors off: %d", r.status)
	}
}

// slowBody hands out its bytes in two halves with a pause, like a large upload on a slow line.
type slowBody struct {
	b     []byte
	half  int
	pause time.Duration
}

func (s *slowBody) Read(p []byte) (int, error) {
	if len(s.b) == 0 {
		return 0, io.EOF
	}
	if len(s.b) <= s.half && s.pause > 0 {
		time.Sleep(s.pause)
		s.pause = 0
	}
	n := len(s.b)
	if n > s.half {
		n = s.half
	}
	n = copy(p, s.b[:n])
	s.b = s.b[n:]
	return n, nil
}

// An upload that takes longer than the server's read timeout must still arrive (ReadTimeout is 30 s in production).
func TestHubMirrorSlowUpload(t *testing.T) {
	dir := t.TempDir()
	// A left-over temporary store of a crashed upload is cleaned at start.
	stale := filepath.Join(dir, "mirror", "upload-stale")
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	e := mirrorEnv(t, dir)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale upload kept: %v", err)
	}
	m := string(storeVector(t, "manifest.json"))
	if r := e.call("POST", "/v1/hub/listings", e.userKey(-1), Map{"manifest": m}); r.status != 201 {
		t.Fatalf("list: %d %s", r.status, r.text)
	}
	srv := httptest.NewUnstartedServer(e.gw.handler)
	srv.Config.ReadTimeout = 300 * time.Millisecond
	srv.Start()
	defer srv.Close()
	car := storeVector(t, "content.car")
	req, _ := http.NewRequest("PUT", srv.URL+"/v1/hub/listings/"+sharepkg.CIDOf([]byte(m))+"/car",
		&slowBody{b: car, half: (len(car) + 1) / 2, pause: 900 * time.Millisecond})
	req.Header.Set("Authorization", "Bearer "+adminKey)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if b, _ := io.ReadAll(r.Body); r.StatusCode != 200 {
		t.Fatalf("slow upload: %d %s", r.StatusCode, b)
	}
}
