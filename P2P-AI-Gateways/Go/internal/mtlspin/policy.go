// =============================================================================
// File: P2P-AI-Gateways/Go/internal/mtlspin/policy.go
// Purpose: Strict mutual TLS 1.3 policy builder and peer-certificate binding
//          validator with revocation, rotation window, and zero plaintext
//          fallback (NEXT_TODO.md:375).
// Security:
//   - CWE-295 / CWE-297: enforces TLS 1.3 minimum, CA pool, client certs, and
//     exact SHA-256 cert-to-peer-ID binding (no InsecureSkipVerify).
//   - CWE-319: plaintext fallback is unconditionally forbidden.
// =============================================================================

package mtlspin

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	// ErrPlaintextForbidden is returned if any caller requests plaintext fallback.
	ErrPlaintextForbidden = errors.New("mtlspin: plaintext fallback is forbidden")
	// ErrInvalidConfig is returned for missing CA pool or insecure TLS settings.
	ErrInvalidConfig = errors.New("mtlspin: invalid mTLS configuration")
	// ErrCertRejected is returned for expired, revoked, or mismatched peer certs.
	ErrCertRejected = errors.New("mtlspin: peer certificate rejected")
)

// Policy defines strict mTLS 1.3 transport requirements.
type Policy struct {
	ClientCAs       *x509.CertPool
	ServerCert      tls.Certificate
	RevokedSerials  map[string]struct{}
	RotationGrace   time.Duration
	AllowPlaintext  bool
	SkipVerifyDebug bool
}

// BuildServerTLSConfig returns a TLS 1.3 mutual-auth config, refusing insecure options.
func BuildServerTLSConfig(p Policy) (*tls.Config, error) {
	if p.AllowPlaintext {
		return nil, ErrPlaintextForbidden
	}
	if p.SkipVerifyDebug {
		return nil, fmt.Errorf("%w: certificate verification cannot be skipped", ErrInvalidConfig)
	}
	if p.ClientCAs == nil {
		return nil, fmt.Errorf("%w: ClientCAs pool is required", ErrInvalidConfig)
	}
	if len(p.ServerCert.Certificate) == 0 {
		return nil, fmt.Errorf("%w: server certificate is required", ErrInvalidConfig)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    p.ClientCAs,
		Certificates: []tls.Certificate{p.ServerCert},
	}, nil
}

// CertPeerID derives the pinned peer ID ("peer-" + 24 hex chars of SHA-256(DER)).
func CertPeerID(cert *x509.Certificate) (string, error) {
	if cert == nil || len(cert.Raw) == 0 {
		return "", fmt.Errorf("%w: empty certificate", ErrCertRejected)
	}
	sum := sha256.Sum256(cert.Raw)
	return "peer-" + hex.EncodeToString(sum[:12]), nil
}

// VerifyPeerCert verifies CA chain, validity window, revocation, and exact cert-to-peer-ID binding.
// Returns (needsRotation, nil) when valid and inside rotationGrace before NotAfter.
func VerifyPeerCert(cert *x509.Certificate, expectedPeerID string, roots *x509.CertPool, revoked map[string]struct{}, rotationGrace time.Duration, now time.Time) (bool, error) {
	if cert == nil || roots == nil {
		return false, fmt.Errorf("%w: cert and CA roots required", ErrCertRejected)
	}
	serial := strings.ToLower(cert.SerialNumber.Text(16))
	if _, isRevoked := revoked[serial]; isRevoked {
		return false, fmt.Errorf("%w: certificate serial revoked", ErrCertRejected)
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return false, fmt.Errorf("%w: certificate outside validity window", ErrCertRejected)
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return false, fmt.Errorf("%w: chain verify failed: %v", ErrCertRejected, err)
	}
	gotID, err := CertPeerID(cert)
	if err != nil || gotID != expectedPeerID {
		return false, fmt.Errorf("%w: peer id does not match certificate", ErrCertRejected)
	}
	needsRotate := rotationGrace > 0 && cert.NotAfter.Sub(now) <= rotationGrace
	return needsRotate, nil
}
