// =============================================================================
// File: P2P-AI-Gateways/Go/internal/mtlsplan/mtlsplan.go
// Purpose: mTLS 1.3 peer-ID-to-cert SPIFFE URI SAN binding, revocation and
//          rotation TTL verifier, no-plaintext-fallback guard, and
//          Ed25519-compatible signed-plan expiry/nonce/replay cache backed by
//          an O(1) bounded LRU (NEXT_TODO.md:375/376, security-model.md).
//
// Capability contract:
//   - needs: none (Go standard library only)
//   - fails: ErrPlaintextForbidden, ErrInvalidConfig, ErrCertRejected,
//            ErrRevocationStale, ErrInvalidPlan, ErrBadSignature,
//            ErrExpiredOrSkewed, ErrUnauthorizedPeer, ErrReplay,
//            ErrReplayCacheFull
//   - provide: TransportPolicy, CertStatus, BuildTLSConfig,
//              VerifyPeerCertificate, SignedPlan, CanonicalPlanBytes,
//              SignPlan, VerifierConfig, ReplayStats, PlanVerifier,
//              NewPlanVerifier
//
// Security:
//   - CWE-20: strict peer-ID, trust-domain, SHA-256 digest, layer, and
//     timestamp validation.
//   - CWE-294: nonce replay tracking with configurable fail-closed mode
//     (default true) so unexpired nonces are never silently evicted unless
//     explicitly opted out.
//   - CWE-295 / CWE-297: enforces TLS 1.3 only, CA chain verification, exact
//     SPIFFE URI SAN peer-ID binding, CRL freshness, and rotation TTL checks.
//   - CWE-319: plaintext fallback is unconditionally forbidden in both TLS
//     configs and signed execution plans.
//   - CWE-345 / CWE-347: domain-separated netstring-framed Ed25519 signing.
//   - CWE-400: O(1) bounded LRU replay cache capped at MaxAllowedCacheEntries.
// =============================================================================

package mtlsplan

import (
	"container/list"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DomainTag prevents cross-protocol Ed25519 signature confusion (CWE-347).
	DomainTag = "P2PGPU-MTLSPLAN-V1\x00"
	// PlanVersionV1 is the supported signed execution plan schema version.
	PlanVersionV1 = 1
	// DefaultMaxPlanLifetimeSec bounds accepted execution plan lifetime (5 min).
	DefaultMaxPlanLifetimeSec int64 = 300
	// DefaultMaxClockSkewSec tolerates bounded NTP drift between peers.
	DefaultMaxClockSkewSec int64 = 30
	// DefaultMaxCacheEntries bounds replay LRU entries (CWE-400).
	DefaultMaxCacheEntries = 4096
	// MaxAllowedCacheEntries is the hard ceiling on replay LRU entries.
	MaxAllowedCacheEntries = 65536
	// MaxFieldBytes caps identifier strings in signed plans and policies.
	MaxFieldBytes = 256
)

var (
	// ErrPlaintextForbidden is returned whenever plaintext fallback is requested.
	ErrPlaintextForbidden = errors.New("mtlsplan: plaintext fallback is forbidden")
	// ErrInvalidConfig is returned for insecure or incomplete TLS/verifier config.
	ErrInvalidConfig = errors.New("mtlsplan: invalid mTLS or verifier configuration")
	// ErrCertRejected is returned for expired, revoked, oversized-TTL, or mismatched certs.
	ErrCertRejected = errors.New("mtlsplan: peer certificate rejected")
	// ErrRevocationStale is returned when revocation data exceeds MaxRevocationAge.
	ErrRevocationStale = errors.New("mtlsplan: revocation snapshot is stale")
	// ErrInvalidPlan indicates malformed fields, bad digest, or plaintext plan flag.
	ErrInvalidPlan = errors.New("mtlsplan: invalid signed execution plan")
	// ErrBadSignature indicates failed Ed25519 signature verification.
	ErrBadSignature = errors.New("mtlsplan: signature verification failed")
	// ErrExpiredOrSkewed indicates expired, future-dated, or over-long plan lifetime.
	ErrExpiredOrSkewed = errors.New("mtlsplan: plan expired or outside clock skew")
	// ErrUnauthorizedPeer indicates peer or signer ID mismatch.
	ErrUnauthorizedPeer = errors.New("mtlsplan: unauthorized peer or signer")
	// ErrReplay indicates a duplicate nonce was presented before expiry.
	ErrReplay = errors.New("mtlsplan: replay nonce detected")
	// ErrReplayCacheFull indicates live nonces saturated the cache in fail-closed mode.
	ErrReplayCacheFull = errors.New("mtlsplan: replay cache full of live nonces")
)

// TransportPolicy defines strict mTLS 1.3 and SPIFFE SAN binding requirements.
type TransportPolicy struct {
	ClientCAs          *x509.CertPool
	ServerCert         tls.Certificate
	TrustDomain        string
	MinVersion         uint16
	MaxVersion         uint16
	AllowPlaintext     bool
	InsecureSkipVerify bool
	RevokedSerials     map[string]struct{}
	CRLUpdatedAt       time.Time
	MaxRevocationAge   time.Duration
	MaxCertTTL         time.Duration
	RotationGrace      time.Duration
}

// CertStatus reports certificate rotation and remaining lifetime after verification.
type CertStatus struct {
	PeerID        string
	SPIFFEID      string
	NeedsRotation bool
	RemainingTTL  time.Duration
}

func isValidID(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func normalizeSerialHex(raw string) (string, bool) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(raw), "0x"))
	if trimmed == "" || len(trimmed) > 128 {
		return "", false
	}
	var bi big.Int
	if _, ok := bi.SetString(trimmed, 16); !ok || bi.Sign() < 0 {
		return "", false
	}
	return strings.ToLower(bi.Text(16)), true
}

func isLowerSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// BuildTLSConfig returns a mutually authenticated TLS 1.3 config, refusing any
// plaintext fallback, skip-verify setting, or TLS version below 1.3.
func BuildTLSConfig(p TransportPolicy) (*tls.Config, error) {
	if p.AllowPlaintext {
		return nil, ErrPlaintextForbidden
	}
	if p.InsecureSkipVerify {
		return nil, fmt.Errorf("%w: certificate verification cannot be bypassed", ErrInvalidConfig)
	}
	if p.MinVersion != 0 && p.MinVersion < tls.VersionTLS13 {
		return nil, fmt.Errorf("%w: minimum TLS version must be 1.3", ErrInvalidConfig)
	}
	if p.MaxVersion != 0 && p.MaxVersion < tls.VersionTLS13 {
		return nil, fmt.Errorf("%w: maximum TLS version must be 1.3", ErrInvalidConfig)
	}
	if p.ClientCAs == nil {
		return nil, fmt.Errorf("%w: ClientCAs pool required", ErrInvalidConfig)
	}
	if len(p.ServerCert.Certificate) == 0 {
		return nil, fmt.Errorf("%w: ServerCert required", ErrInvalidConfig)
	}
	if !isValidID(p.TrustDomain, MaxFieldBytes) {
		return nil, fmt.Errorf("%w: valid TrustDomain required", ErrInvalidConfig)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    p.ClientCAs,
		Certificates: []tls.Certificate{p.ServerCert},
	}, nil
}

// VerifyPeerCertificate enforces CA chain validity, revocation-list freshness,
// serial revocation, max TTL, rotation window, and exact SPIFFE URI SAN binding
// ("spiffe://<TrustDomain>/peer/<expectedPeerID>").
func VerifyPeerCertificate(cert *x509.Certificate, intermediates []*x509.Certificate, expectedPeerID string, p TransportPolicy, now time.Time) (CertStatus, error) {
	if p.AllowPlaintext {
		return CertStatus{}, ErrPlaintextForbidden
	}
	if p.InsecureSkipVerify {
		return CertStatus{}, fmt.Errorf("%w: certificate verification cannot be bypassed", ErrInvalidConfig)
	}
	if cert == nil || p.ClientCAs == nil {
		return CertStatus{}, fmt.Errorf("%w: certificate and CA pool required", ErrCertRejected)
	}
	if !isValidID(p.TrustDomain, MaxFieldBytes) || !isValidID(expectedPeerID, MaxFieldBytes) {
		return CertStatus{}, fmt.Errorf("%w: invalid trust domain or peer ID", ErrCertRejected)
	}
	if p.MaxRevocationAge > 0 {
		if p.CRLUpdatedAt.IsZero() || now.Before(p.CRLUpdatedAt) || now.Sub(p.CRLUpdatedAt) > p.MaxRevocationAge {
			return CertStatus{}, ErrRevocationStale
		}
	}
	if cert.SerialNumber == nil {
		return CertStatus{}, fmt.Errorf("%w: missing certificate serial", ErrCertRejected)
	}
	certSerial := strings.ToLower(cert.SerialNumber.Text(16))
	for rev := range p.RevokedSerials {
		norm, ok := normalizeSerialHex(rev)
		if !ok {
			return CertStatus{}, fmt.Errorf("%w: malformed revoked serial entry", ErrInvalidConfig)
		}
		if norm == certSerial {
			return CertStatus{}, fmt.Errorf("%w: certificate serial revoked", ErrCertRejected)
		}
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return CertStatus{}, fmt.Errorf("%w: certificate outside validity window", ErrCertRejected)
	}
	if p.MaxCertTTL > 0 && cert.NotAfter.Sub(cert.NotBefore) > p.MaxCertTTL {
		return CertStatus{}, fmt.Errorf("%w: certificate lifetime exceeds MaxCertTTL", ErrCertRejected)
	}
	var interPool *x509.CertPool
	if len(intermediates) > 0 {
		interPool = x509.NewCertPool()
		for _, ic := range intermediates {
			if ic != nil {
				interPool.AddCert(ic)
			}
		}
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:         p.ClientCAs,
		Intermediates: interPool,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return CertStatus{}, fmt.Errorf("%w: chain verify failed: %v", ErrCertRejected, err)
	}

	expectedSPIFFE := "spiffe://" + p.TrustDomain + "/peer/" + expectedPeerID
	matched := false
	for _, u := range cert.URIs {
		if u == nil {
			continue
		}
		if u.Scheme != "spiffe" {
			continue
		}
		full := u.String()
		if full == expectedSPIFFE {
			matched = true
			continue
		}
		// Reject any conflicting SPIFFE peer identity SAN on the same leaf cert.
		if strings.HasPrefix(u.Path, "/peer/") {
			return CertStatus{}, fmt.Errorf("%w: conflicting peer SPIFFE SAN", ErrCertRejected)
		}
	}
	if !matched {
		return CertStatus{}, fmt.Errorf("%w: missing matching SPIFFE URI SAN", ErrCertRejected)
	}
	rem := cert.NotAfter.Sub(now)
	needsRotate := p.RotationGrace > 0 && rem <= p.RotationGrace
	return CertStatus{
		PeerID:        expectedPeerID,
		SPIFFEID:      expectedSPIFFE,
		NeedsRotation: needsRotate,
		RemainingTTL:  rem,
	}, nil
}

// SignedPlan is the Ed25519-signed execution plan envelope (NEXT_TODO.md:364/376).
type SignedPlan struct {
	Version            int
	PlanID             string
	SessionID          string
	ModelSHA256        string
	PeerID             string
	DeviceID           string
	LayerStart         int
	LayerEnd           int
	MemoryReserveBytes int64
	IssuedAtUnix       int64
	ExpiresAtUnix      int64
	Nonce              [16]byte
	SignerID           string
	RequireMTLS        bool
}

func validatePlanFields(p SignedPlan) error {
	if p.Version != PlanVersionV1 {
		return fmt.Errorf("%w: unsupported plan version", ErrInvalidPlan)
	}
	if !p.RequireMTLS {
		return ErrPlaintextForbidden
	}
	if !isValidID(p.PlanID, MaxFieldBytes) || !isValidID(p.SessionID, MaxFieldBytes) ||
		!isValidID(p.PeerID, MaxFieldBytes) || !isValidID(p.DeviceID, MaxFieldBytes) ||
		!isValidID(p.SignerID, MaxFieldBytes) {
		return fmt.Errorf("%w: invalid identifier field", ErrInvalidPlan)
	}
	if !isLowerSHA256(p.ModelSHA256) {
		return fmt.Errorf("%w: ModelSHA256 must be 64 lowercase hex chars", ErrInvalidPlan)
	}
	if p.LayerStart < 0 || p.LayerEnd <= p.LayerStart || p.MemoryReserveBytes <= 0 {
		return fmt.Errorf("%w: invalid layer range or memory reservation", ErrInvalidPlan)
	}
	if p.IssuedAtUnix <= 0 || p.ExpiresAtUnix <= p.IssuedAtUnix {
		return fmt.Errorf("%w: invalid timestamps", ErrInvalidPlan)
	}
	return nil
}

func appendNetstring(b []byte, s string) []byte {
	b = strconv.AppendInt(b, int64(len(s)), 10)
	b = append(b, ':')
	return append(b, s...)
}

func appendInt64BE(b []byte, v int64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	return append(b, buf[:]...)
}

// CanonicalPlanBytes serializes p deterministically with domain separation and
// netstring length prefixes to prevent field-boundary ambiguity (CWE-345).
func CanonicalPlanBytes(p SignedPlan) []byte {
	var b []byte
	b = append(b, DomainTag...)
	b = appendInt64BE(b, int64(p.Version))
	b = appendNetstring(b, p.PlanID)
	b = appendNetstring(b, p.SessionID)
	b = appendNetstring(b, p.ModelSHA256)
	b = appendNetstring(b, p.PeerID)
	b = appendNetstring(b, p.DeviceID)
	b = appendInt64BE(b, int64(p.LayerStart))
	b = appendInt64BE(b, int64(p.LayerEnd))
	b = appendInt64BE(b, p.MemoryReserveBytes)
	b = appendInt64BE(b, p.IssuedAtUnix)
	b = appendInt64BE(b, p.ExpiresAtUnix)
	b = append(b, p.Nonce[:]...)
	b = appendNetstring(b, p.SignerID)
	if p.RequireMTLS {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	return b
}

// SignPlan signs a validated plan using an Ed25519 private key.
func SignPlan(priv ed25519.PrivateKey, p SignedPlan) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid Ed25519 private key length", ErrInvalidConfig)
	}
	if err := validatePlanFields(p); err != nil {
		return nil, err
	}
	return ed25519.Sign(priv, CanonicalPlanBytes(p)), nil
}

// VerifierConfig configures a PlanVerifier and its O(1) bounded LRU replay cache.
type VerifierConfig struct {
	GatewayPublicKey ed25519.PublicKey
	TrustedSignerID  string
	ExpectedPeerID   string
	MaxLifetimeSec   int64
	MaxClockSkewSec  int64
	MaxCacheEntries  int
	// AllowLRUEviction permits O(1) eviction of the oldest live nonce when the
	// cache is saturated. Defaults to false (fail closed with ErrReplayCacheFull)
	// so unexpired nonces cannot be evicted unless explicitly opted in.
	AllowLRUEviction bool
}

// ReplayStats reports bounded LRU occupancy and eviction totals.
type ReplayStats struct {
	Entries    int
	MaxEntries int
	Evictions  uint64
}

type nonceEntry struct {
	nonce     [16]byte
	expiresAt int64
}

// PlanVerifier validates Ed25519-signed plans and tracks nonces in an O(1) LRU.
type PlanVerifier struct {
	mu               sync.Mutex
	pub              ed25519.PublicKey
	signerID         string
	peerID           string
	maxLifetimeSec   int64
	maxClockSkewSec  int64
	maxCacheEntries  int
	allowLRUEviction bool
	items            map[[16]byte]*list.Element
	order            *list.List
	evictions        uint64
}

// NewPlanVerifier builds a PlanVerifier pinned to a gateway Ed25519 public key.
func NewPlanVerifier(cfg VerifierConfig) (*PlanVerifier, error) {
	if len(cfg.GatewayPublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid Ed25519 public key length", ErrInvalidConfig)
	}
	if !isValidID(cfg.TrustedSignerID, MaxFieldBytes) || !isValidID(cfg.ExpectedPeerID, MaxFieldBytes) {
		return nil, fmt.Errorf("%w: valid signer and peer IDs required", ErrInvalidConfig)
	}
	maxLife := cfg.MaxLifetimeSec
	if maxLife <= 0 {
		maxLife = DefaultMaxPlanLifetimeSec
	}
	maxSkew := cfg.MaxClockSkewSec
	if maxSkew < 0 {
		return nil, fmt.Errorf("%w: negative clock skew", ErrInvalidConfig)
	}
	if maxSkew == 0 {
		maxSkew = DefaultMaxClockSkewSec
	}
	maxCache := cfg.MaxCacheEntries
	if maxCache <= 0 {
		maxCache = DefaultMaxCacheEntries
	}
	if maxCache > MaxAllowedCacheEntries {
		return nil, fmt.Errorf("%w: MaxCacheEntries exceeds %d", ErrInvalidConfig, MaxAllowedCacheEntries)
	}
	pubCopy := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pubCopy, cfg.GatewayPublicKey)
	return &PlanVerifier{
		pub:              pubCopy,
		signerID:         cfg.TrustedSignerID,
		peerID:           cfg.ExpectedPeerID,
		maxLifetimeSec:   maxLife,
		maxClockSkewSec:  maxSkew,
		maxCacheEntries:  maxCache,
		allowLRUEviction: cfg.AllowLRUEviction,
		items:            make(map[[16]byte]*list.Element),
		order:            list.New(),
	}, nil
}

// Verify checks plan fields, mTLS requirement, peer/signer binding, expiry/skew,
// Ed25519 signature, and inserts the nonce into the O(1) bounded LRU replay cache.
func (v *PlanVerifier) Verify(p SignedPlan, sig []byte, nowUnix int64) error {
	if err := validatePlanFields(p); err != nil {
		return err
	}
	if p.SignerID != v.signerID || p.PeerID != v.peerID {
		return ErrUnauthorizedPeer
	}
	if p.ExpiresAtUnix-p.IssuedAtUnix > v.maxLifetimeSec {
		return ErrExpiredOrSkewed
	}
	if nowUnix > p.ExpiresAtUnix+v.maxClockSkewSec {
		return ErrExpiredOrSkewed
	}
	if nowUnix+v.maxClockSkewSec < p.IssuedAtUnix {
		return ErrExpiredOrSkewed
	}
	if len(sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	if !ed25519.Verify(v.pub, CanonicalPlanBytes(p), sig) {
		return ErrBadSignature
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if elem, exists := v.items[p.Nonce]; exists {
		ent := elem.Value.(nonceEntry)
		if ent.expiresAt+v.maxClockSkewSec >= nowUnix {
			v.order.MoveToFront(elem)
			return ErrReplay
		}
		// Expired entry can be reclaimed and refreshed in O(1).
		ent.expiresAt = p.ExpiresAtUnix
		elem.Value = ent
		v.order.MoveToFront(elem)
		return nil
	}

	if v.order.Len() >= v.maxCacheEntries {
		tail := v.order.Back()
		if tail == nil {
			return ErrReplayCacheFull
		}
		tailEnt := tail.Value.(nonceEntry)
		if tailEnt.expiresAt+v.maxClockSkewSec < nowUnix || v.allowLRUEviction {
			v.order.Remove(tail)
			delete(v.items, tailEnt.nonce)
			v.evictions++
		} else {
			return ErrReplayCacheFull
		}
	}

	elem := v.order.PushFront(nonceEntry{
		nonce:     p.Nonce,
		expiresAt: p.ExpiresAtUnix,
	})
	v.items[p.Nonce] = elem
	return nil
}

// Stats returns current O(1) bounded LRU replay-cache occupancy and evictions.
func (v *PlanVerifier) Stats() ReplayStats {
	v.mu.Lock()
	defer v.mu.Unlock()
	return ReplayStats{
		Entries:    v.order.Len(),
		MaxEntries: v.maxCacheEntries,
		Evictions:  v.evictions,
	}
}
