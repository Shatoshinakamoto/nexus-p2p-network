// Tests for tls_reject_log.go: the node logs one clear line per certificate-refusal reason (PC finding
// 2026-12-12), never key material, never raw remote text, and not again inside the rate window.
package node

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// captureLog redirects the standard logger for one test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(flags) })
	tlsRejectMu.Lock()
	tlsRejectLast = map[string]time.Time{}
	tlsRejectMu.Unlock()
	return &buf
}

// quietTLSServer is an httptest TLS server whose own handshake errors do not go to the captured log.
func quietTLSServer(h http.Handler) *httptest.Server {
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	return s
}

// otherCAFile writes a freshly generated, unrelated self-signed CA (httptest servers all share one certificate,
// so a second httptest server is not a "wrong CA").
func otherCAFile(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "other test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "other-ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeCAFile(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func leafHash(srv *httptest.Server) string {
	s := sha256.Sum256(srv.Certificate().Raw)
	return hex.EncodeToString(s[:])
}

func TestTLSRejectLogsReasons(t *testing.T) {
	gw := quietTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) }))
	defer gw.Close()
	wrongPin := strings.Repeat("ab", 32)

	cases := []struct {
		name, reason string
		cfg          TLSConfig
	}{
		{"no ca file", "reason=unknown_ca_no_ca_file", TLSConfig{}},
		{"wrong ca", "reason=unknown_ca ", TLSConfig{CAFile: otherCAFile(t)}},
		{"wrong pin with valid chain", "reason=pin_mismatch", TLSConfig{CAFile: writeCAFile(t, gw), PinSHA256: wrongPin}},
		{"wrong pin, pin-only", "reason=pin_mismatch", TLSConfig{PinSHA256: wrongPin, PinOnly: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buf := captureLog(t)
			c, err := NewClient(gw.URL, tc.cfg, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.JSON("GET", "/v1/x", nil, nil); err == nil {
				t.Fatal("handshake should fail")
			}
			out := buf.String()
			if !strings.Contains(out, "tls: refused gateway certificate") || !strings.Contains(out, tc.reason) {
				t.Fatalf("missing reason %q in log: %q", tc.reason, out)
			}
			if !strings.Contains(out, "hint=") {
				t.Fatalf("missing hint: %q", out)
			}
			// SECURITY: no pins, CA paths or PEM in the log (CWE-532).
			if strings.Contains(out, wrongPin) || strings.Contains(out, "BEGIN") || (tc.cfg.CAFile != "" && strings.Contains(out, tc.cfg.CAFile)) {
				t.Fatalf("log leaks configuration: %q", out)
			}
			if strings.Count(out, "\n") != 1 {
				t.Fatalf("want exactly one line, got %q", out)
			}
			// Rate limit: the same failure again inside the window logs nothing more.
			_, _ = c.JSON("GET", "/v1/x", nil, nil)
			if strings.Count(buf.String(), "\n") != 1 {
				t.Fatalf("rate limit failed: %q", buf.String())
			}
		})
	}
}

func TestTLSRejectIncludesServedLeafHashWhenKnown(t *testing.T) {
	gw := quietTLSServer(http.NotFoundHandler())
	defer gw.Close()
	buf := captureLog(t)
	c, err := NewClient(gw.URL, TLSConfig{}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.JSON("GET", "/", nil, nil)
	if !strings.Contains(buf.String(), "served_leaf_sha256="+leafHash(gw)) {
		t.Fatalf("leaf hash missing: %q", buf.String())
	}
	// The pin refusal carries it too.
	buf.Reset()
	captureLog(t)
	buf2 := captureLog(t)
	pc, err := NewClient(gw.URL, TLSConfig{PinSHA256: strings.Repeat("cd", 32), PinOnly: true}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pc.JSON("GET", "/", nil, nil)
	if !strings.Contains(buf2.String(), "reason=pin_mismatch served_leaf_sha256="+leafHash(gw)) {
		t.Fatalf("leaf hash missing: %q", buf.String())
	}
}

func TestTLSRejectQuietOnSuccessAndNonTLSErrors(t *testing.T) {
	gw := quietTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) }))
	defer gw.Close()
	buf := captureLog(t)
	c, err := NewClient(gw.URL, TLSConfig{CAFile: writeCAFile(t, gw)}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.JSON("GET", "/", nil, nil); err != nil {
		t.Fatalf("trusted gateway should work: %v", err)
	}
	// A closed port is a connection error, not a certificate refusal.
	dead, _ := NewClient("https://127.0.0.1:1", TLSConfig{}, time.Second)
	_, _ = dead.JSON("GET", "/", nil, nil)
	if buf.Len() != 0 {
		t.Fatalf("unexpected log: %q", buf.String())
	}
}

func TestSafeASCIIStripsControls(t *testing.T) {
	if got := safeASCII("host\r\nreason=forged\x1b[31m"); strings.ContainsAny(got, "\r\n\x1b ") {
		t.Fatalf("control chars kept: %q", got)
	}
	if len(safeASCII(strings.Repeat("a", 1000))) > 255 {
		t.Fatal("not capped")
	}
}
