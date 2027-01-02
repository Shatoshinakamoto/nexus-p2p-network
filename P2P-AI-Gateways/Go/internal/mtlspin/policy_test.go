package mtlspin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func selfSignedCAAndLeaf(t *testing.T, notAfter time.Time, serial int64) (*x509.CertPool, *x509.Certificate, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Hour)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "nexus-test-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "peer-leaf"},
		NotBefore:    now,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return pool, leafCert, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

func TestBuildServerTLSConfigAndRejectsInsecure(t *testing.T) {
	pool, _, srvCert := selfSignedCAAndLeaf(t, time.Now().Add(24*time.Hour), 2)
	cfg, err := BuildServerTLSConfig(Policy{ClientCAs: pool, ServerCert: srvCert})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("expected strict TLS 1.3 mTLS config, got min=%d auth=%v", cfg.MinVersion, cfg.ClientAuth)
	}
	if _, err := BuildServerTLSConfig(Policy{ClientCAs: pool, ServerCert: srvCert, AllowPlaintext: true}); !errors.Is(err, ErrPlaintextForbidden) {
		t.Fatalf("expected ErrPlaintextForbidden, got %v", err)
	}
	if _, err := BuildServerTLSConfig(Policy{ClientCAs: pool, ServerCert: srvCert, SkipVerifyDebug: true}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for SkipVerifyDebug, got %v", err)
	}
}

func TestVerifyPeerCertBindingRevocationAndRotation(t *testing.T) {
	now := time.Now()
	pool, leaf, _ := selfSignedCAAndLeaf(t, now.Add(2*time.Hour), 42)
	peerID, err := CertPeerID(leaf)
	if err != nil {
		t.Fatal(err)
	}
	rotate, err := VerifyPeerCert(leaf, peerID, pool, nil, 6*time.Hour, now)
	if err != nil || !rotate {
		t.Fatalf("expected valid cert needing rotation, got rotate=%v err=%v", rotate, err)
	}
	if _, err := VerifyPeerCert(leaf, "peer-000000000000000000000000", pool, nil, time.Hour, now); !errors.Is(err, ErrCertRejected) {
		t.Fatalf("mismatched peer ID must fail, got %v", err)
	}
	revoked := map[string]struct{}{strings.ToLower(leaf.SerialNumber.Text(16)): {}}
	if _, err := VerifyPeerCert(leaf, peerID, pool, revoked, time.Hour, now); !errors.Is(err, ErrCertRejected) {
		t.Fatalf("revoked cert must fail, got %v", err)
	}
}
