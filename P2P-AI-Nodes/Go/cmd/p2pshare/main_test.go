// main_test.go — tests of the p2pshare command helpers (CSH-16): the exchange HTTP handler (fixed protocol, body cap,
// method check, busy when the in-flight set is full), the gateway URL rule (https only unless allowed, no user info),
// the loopback check for `serve`, the key and API key file checks (owner-only, CWE-732), lease files written
// atomically by CID, and posting a lease without following redirects (the API key never leaves the gateway host).
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

func TestExchangeHandler(t *testing.T) {
	s, err := sharestore.Open(filepath.Join(t.TempDir(), "s"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	blk := []byte("hello block")
	c := sharestore.CIDOf(sharestore.CodecRaw, blk)
	if err := s.Write(c, blk); err != nil {
		t.Fatal(err)
	}
	slots := make(chan struct{}, 1)
	srv := httptest.NewServer(exchangeHandler(s, slots, nil))
	defer srv.Close()
	post := func(b []byte) (int, []byte) {
		r, err := http.Post(srv.URL+"/v1/share/exchange", "application/octet-stream", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		out, _ := io.ReadAll(r.Body)
		return r.StatusCode, out
	}
	if st, a := post(sharestore.GetRequest(c)); st != 200 || a[0] != sharestore.StatusOK || !bytes.Equal(a[1:], blk) {
		t.Fatalf("GET: %d %x", st, a)
	}
	if st, _ := post(make([]byte, maxExchangeBody+1)); st != 413 {
		t.Fatalf("too large: %d", st)
	}
	if r, _ := http.Get(srv.URL + "/v1/share/exchange"); r.StatusCode != 405 {
		t.Fatalf("GET method: %d", r.StatusCode)
	}
	slots <- struct{}{} // the one upload slot is taken
	if _, a := post(sharestore.GetRequest(c)); !bytes.Equal(a, []byte{sharestore.StatusBusy}) {
		t.Fatalf("busy: %x", a)
	}
}

func TestGatewayAndListenRules(t *testing.T) {
	for raw, allow := range map[string]bool{"https://gw.example.org": false, "http://127.0.0.1:8080": true} {
		if _, err := gatewayURL(raw, allow); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
	for _, raw := range []string{"http://gw.example.org", "https://u:p@gw.example.org", "https://gw.example.org/?x=1", "ftp://x", "https://"} {
		if _, err := gatewayURL(raw, false); err == nil {
			t.Errorf("%s must be refused", raw)
		}
	}
	for addr, want := range map[string]bool{"127.0.0.1:7740": true, "[::1]:7740": true, "localhost:1": true,
		"0.0.0.0:7740": false, ":7740": false, "192.0.2.1:7740": false, "nonsense": false} {
		if isLoopback(addr) != want {
			t.Errorf("%s: want %v", addr, want)
		}
	}
}

func TestKeyFilesAndLeaseWrite(t *testing.T) {
	dir := t.TempDir()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	p := filepath.Join(dir, "key.pk8")
	if err := os.WriteFile(p, der, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadKey(p)
	if err != nil || !got.Equal(k) {
		t.Fatalf("load key: %v", err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(p, 0o644)
		if _, err := loadKey(p); err == nil {
			t.Fatal("a key readable by others must be refused (CWE-732)")
		}
	}
	if err := writeLease(dir, "bafkreitest", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "bafkreitest.lease.json"))
	if err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("lease file: %v %v", fi, err)
	}
}

func TestPostLeaseNoRedirect(t *testing.T) {
	var sawKey string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawKey = r.Header.Get("Authorization")
	}))
	defer other.Close()
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/hub/leases" || r.Header.Get("Authorization") != "Bearer k1" {
			w.WriteHeader(400)
			return
		}
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer gw.Close()
	u, _ := url.Parse(gw.URL)
	st, err := postLease(t.Context(), u, "k1", []byte("{}"))
	if err != nil || st != http.StatusTemporaryRedirect || sawKey != "" {
		t.Fatalf("redirect must not be followed: %d %v key-at-other=%q", st, err, sawKey)
	}
}

func TestPublisherProofMessage(t *testing.T) {
	// Must match the gateway's pubSigned (hub_publishers.go) byte for byte.
	got := string(publisherProofMessage("gw-1", "p2pcb1_x", "ab"))
	if got != "NEXUS-SHARE-PUBLISHER-BIND-v1\x00gw-1\x00p2pcb1_x\x00ab" {
		t.Fatalf("message %q", got)
	}
	if !challengeRe.MatchString("p2pcb1_"+strings.Repeat("A", 43)) || challengeRe.MatchString("p2pcb1_short") {
		t.Fatal("challenge format")
	}
	if gatewayIDRe.MatchString("gw 1") || !gatewayIDRe.MatchString("gw-1.example") {
		t.Fatal("gateway id format")
	}
}
