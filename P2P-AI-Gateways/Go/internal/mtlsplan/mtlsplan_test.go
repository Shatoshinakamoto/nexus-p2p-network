package mtlsplan

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"
)

func makeTestCAAndLeaf(t *testing.T, spiffeURIs []string, serial int64, notBefore, notAfter time.Time) (*x509.CertPool, *x509.Certificate, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "nexus-test-ca"},
		NotBefore:             notBefore.Add(-time.Hour),
		NotAfter:              notAfter.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf key: %v", err)
	}
	var uris []*url.URL
	for _, raw := range spiffeURIs {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse uri %q: %v", raw, err)
		}
		uris = append(uris, u)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "peer-leaf"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		URIs:         uris,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("leaf cert: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{leafDER},
		PrivateKey:  leafKey,
	}
	return pool, leafCert, tlsCert
}

func TestBuildTLSConfigGuards(t *testing.T) {
	now := time.Now().UTC()
	pool, _, tlsCert := makeTestCAAndLeaf(t, []string{"spiffe://nexus.local/peer/node-a"}, 0x1a, now.Add(-time.Minute), now.Add(24*time.Hour))

	cfg, err := BuildTLSConfig(TransportPolicy{
		ClientCAs:   pool,
		ServerCert:  tlsCert,
		TrustDomain: "nexus.local",
	})
	if err != nil {
		t.Fatalf("BuildTLSConfig valid failed: %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 || cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("unexpected TLS config: min=%x max=%x auth=%v", cfg.MinVersion, cfg.MaxVersion, cfg.ClientAuth)
	}

	if _, err := BuildTLSConfig(TransportPolicy{
		ClientCAs:      pool,
		ServerCert:     tlsCert,
		TrustDomain:    "nexus.local",
		AllowPlaintext: true,
	}); !errors.Is(err, ErrPlaintextForbidden) {
		t.Fatalf("plaintext: got %v, want ErrPlaintextForbidden", err)
	}
	if _, err := BuildTLSConfig(TransportPolicy{
		ClientCAs:   pool,
		ServerCert:  tlsCert,
		TrustDomain: "nexus.local",
		MinVersion:  tls.VersionTLS12,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("TLS 1.2: got %v, want ErrInvalidConfig", err)
	}
	if _, err := BuildTLSConfig(TransportPolicy{
		ClientCAs:          pool,
		ServerCert:         tlsCert,
		TrustDomain:        "nexus.local",
		InsecureSkipVerify: true,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("skip verify: got %v, want ErrInvalidConfig", err)
	}
}

func TestVerifyPeerCertificateSPIFFEAndLifecycle(t *testing.T) {
	now := time.Now().UTC()
	pool, leaf, tlsCert := makeTestCAAndLeaf(t, []string{"spiffe://nexus.local/peer/node-a"}, 0x2a, now.Add(-time.Hour), now.Add(30*time.Minute))
	pol := TransportPolicy{
		ClientCAs:        pool,
		ServerCert:       tlsCert,
		TrustDomain:      "nexus.local",
		CRLUpdatedAt:     now.Add(-time.Minute),
		MaxRevocationAge: 10 * time.Minute,
		MaxCertTTL:       2 * time.Hour,
		RotationGrace:    time.Hour,
	}

	status, err := VerifyPeerCertificate(leaf, nil, "node-a", pol, now)
	if err != nil {
		t.Fatalf("valid cert rejected: %v", err)
	}
	if !status.NeedsRotation || status.SPIFFEID != "spiffe://nexus.local/peer/node-a" {
		t.Fatalf("unexpected status: %+v", status)
	}

	// Wrong peer ID fails SAN binding.
	if _, err := VerifyPeerCertificate(leaf, nil, "node-b", pol, now); !errors.Is(err, ErrCertRejected) {
		t.Fatalf("wrong peer ID: got %v", err)
	}

	// Revoked serial (with 0x prefix normalization) fails.
	revPol := pol
	revPol.RevokedSerials = map[string]struct{}{"0x2A": {}}
	if _, err := VerifyPeerCertificate(leaf, nil, "node-a", revPol, now); !errors.Is(err, ErrCertRejected) {
		t.Fatalf("revoked serial: got %v", err)
	}

	// Stale revocation snapshot fails closed.
	stalePol := pol
	stalePol.CRLUpdatedAt = now.Add(-time.Hour)
	if _, err := VerifyPeerCertificate(leaf, nil, "node-a", stalePol, now); !errors.Is(err, ErrRevocationStale) {
		t.Fatalf("stale CRL: got %v", err)
	}

	// Excessive cert TTL rejected.
	ttlPol := pol
	ttlPol.MaxCertTTL = 10 * time.Minute
	if _, err := VerifyPeerCertificate(leaf, nil, "node-a", ttlPol, now); !errors.Is(err, ErrCertRejected) {
		t.Fatalf("max TTL exceeded: got %v", err)
	}

	// Conflicting second SPIFFE peer SAN rejected.
	pool2, multiLeaf, _ := makeTestCAAndLeaf(t, []string{
		"spiffe://nexus.local/peer/node-a",
		"spiffe://nexus.local/peer/node-evil",
	}, 0x3b, now.Add(-time.Hour), now.Add(time.Hour))
	pol2 := pol
	pol2.ClientCAs = pool2
	if _, err := VerifyPeerCertificate(multiLeaf, nil, "node-a", pol2, now); !errors.Is(err, ErrCertRejected) {
		t.Fatalf("conflicting SAN: got %v", err)
	}
}

func makeSamplePlan(nowUnix int64, nonceByte byte) SignedPlan {
	var nonce [16]byte
	nonce[0] = nonceByte
	return SignedPlan{
		Version:            PlanVersionV1,
		PlanID:             "plan-001",
		SessionID:          "sess-001",
		ModelSHA256:        strings.Repeat("b", 64),
		PeerID:             "node-a",
		DeviceID:           "gpu-0",
		LayerStart:         0,
		LayerEnd:           16,
		MemoryReserveBytes: 2 << 30,
		IssuedAtUnix:       nowUnix,
		ExpiresAtUnix:      nowUnix + 120,
		Nonce:              nonce,
		SignerID:           "gw-main",
		RequireMTLS:        true,
	}
}

func TestPlanVerifierEd25519AndReplayLRU(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 key: %v", err)
	}
	now := int64(1_800_000_000)

	// Default fail-closed replay cache mode (AllowLRUEviction=false).
	vClosed, err := NewPlanVerifier(VerifierConfig{
		GatewayPublicKey: pub,
		TrustedSignerID:  "gw-main",
		ExpectedPeerID:   "node-a",
		MaxCacheEntries:  2,
	})
	if err != nil {
		t.Fatalf("NewPlanVerifier closed failed: %v", err)
	}
	p1 := makeSamplePlan(now, 1)
	s1, err := SignPlan(priv, p1)
	if err != nil {
		t.Fatalf("SignPlan p1: %v", err)
	}
	if err := vClosed.Verify(p1, s1, now+5); err != nil {
		t.Fatalf("Verify p1 failed: %v", err)
	}
	// Replay detected.
	if err := vClosed.Verify(p1, s1, now+10); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay p1: got %v, want ErrReplay", err)
	}
	// Tampered plan fails signature check.
	tampered := p1
	tampered.LayerEnd = 17
	if err := vClosed.Verify(tampered, s1, now+10); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered: got %v, want ErrBadSignature", err)
	}
	// Plaintext plan rejected unconditionally.
	plain := p1
	plain.RequireMTLS = false
	if _, err := SignPlan(priv, plain); !errors.Is(err, ErrPlaintextForbidden) {
		t.Fatalf("plaintext plan: got %v", err)
	}
	// Fill cache to 2, 3rd live nonce fails closed.
	p2 := makeSamplePlan(now, 2)
	s2, _ := SignPlan(priv, p2)
	if err := vClosed.Verify(p2, s2, now+5); err != nil {
		t.Fatalf("Verify p2 failed: %v", err)
	}
	p3 := makeSamplePlan(now, 3)
	s3, _ := SignPlan(priv, p3)
	if err := vClosed.Verify(p3, s3, now+5); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatalf("full cache closed: got %v, want ErrReplayCacheFull", err)
	}
	// Expired plan rejected.
	if err := vClosed.Verify(p3, s3, now+200); !errors.Is(err, ErrExpiredOrSkewed) {
		t.Fatalf("expired plan: got %v, want ErrExpiredOrSkewed", err)
	}
	// Once p1 expires past skew, p4 reclaims expired tail slot in O(1).
	p4 := makeSamplePlan(now+200, 4)
	s4, _ := SignPlan(priv, p4)
	if err := vClosed.Verify(p4, s4, now+205); err != nil {
		t.Fatalf("reclaim expired slot failed: %v", err)
	}
	if st := vClosed.Stats(); st.Entries != 2 || st.Evictions != 1 {
		t.Fatalf("unexpected closed stats: %+v", st)
	}

	// Bounded O(1) LRU eviction mode (AllowLRUEviction=true).
	vLRU, err := NewPlanVerifier(VerifierConfig{
		GatewayPublicKey: pub,
		TrustedSignerID:  "gw-main",
		ExpectedPeerID:   "node-a",
		MaxCacheEntries:  2,
		AllowLRUEviction: true,
	})
	if err != nil {
		t.Fatalf("NewPlanVerifier LRU failed: %v", err)
	}
	_ = vLRU.Verify(p1, s1, now+5)
	_ = vLRU.Verify(p2, s2, now+5)
	// Touch p1 so p2 becomes least-recently-used tail.
	if err := vLRU.Verify(p1, s1, now+6); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected replay touching p1: %v", err)
	}
	if err := vLRU.Verify(p3, s3, now+6); err != nil {
		t.Fatalf("LRU eviction insert p3 failed: %v", err)
	}
	if st := vLRU.Stats(); st.Entries != 2 || st.Evictions != 1 {
		t.Fatalf("unexpected LRU stats: %+v", st)
	}
	// p1 must still trigger ErrReplay (was most recently used).
	if err := vLRU.Verify(p1, s1, now+7); !errors.Is(err, ErrReplay) {
		t.Fatalf("p1 should remain cached: got %v", err)
	}
}
