// Package planverify verifies Ed25519-signed distributed execution plans,
// enforcing expiry, clock-skew bounds, peer authorization, and fail-closed
// replay-nonce caching (`NEXT_TODO.md:376`, `CWE-294`, `CWE-345`, `CWE-347`).
//
// Dependencies: Go standard library only.
package planverify

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"strconv"
	"sync"
)

const (
	// DomainTag prevents cross-protocol signature confusion (`CWE-347`).
	DomainTag = "P2PGPU-PLAN-V1\x00"
	// MaxLifetimeSec bounds accepted execution plan lifetime (5 min).
	MaxLifetimeSec int64 = 300
	// MaxClockSkewSec tolerates small NTP drift between gateway and worker.
	MaxClockSkewSec int64 = 30
	// DefaultMaxCachedNonces bounds replay-cache memory (`CWE-400`).
	DefaultMaxCachedNonces = 4096
	// MaxFieldBytes caps each string field inside Plan (`CWE-400`).
	MaxFieldBytes = 4096
)

// Plan is the canonical execution-plan envelope signed by the gateway.
type Plan struct {
	PlanID     string
	PeerID     string
	ModelSHA   string
	LayerStart int
	LayerEnd   int
	IssuedAt   int64
	ExpiresAt  int64
	Nonce      [16]byte
}

var (
	// ErrInvalidPlan indicates missing fields, inverted layers, or bad timestamps.
	ErrInvalidPlan = errors.New("invalid execution plan")
	// ErrBadSignature indicates an invalid Ed25519 signature over the tagged bytes.
	ErrBadSignature = errors.New("execution plan signature verification failed")
	// ErrExpiredOrSkewed indicates expired, not-yet-valid, or overly long-lived plan.
	ErrExpiredOrSkewed = errors.New("execution plan expired or outside clock skew")
	// ErrUnauthorizedPeer indicates the plan was issued for a different worker peer.
	ErrUnauthorizedPeer = errors.New("execution plan peer mismatch")
	// ErrReplay indicates the nonce was already seen.
	ErrReplay = errors.New("execution plan replay detected")
	// ErrReplayCacheFull indicates the cache is saturated; fails closed instead of evicting live nonces.
	ErrReplayCacheFull = errors.New("execution plan replay cache full")
)

// CanonicalBytes serializes p deterministically with DomainTag length-prefixing
// to prevent field-boundary ambiguity (`CWE-345`).
func CanonicalBytes(p Plan) []byte {
	var b []byte
	b = append(b, DomainTag...)
	b = appendLenStr(b, p.PlanID)
	b = appendLenStr(b, p.PeerID)
	b = appendLenStr(b, p.ModelSHA)
	b = appendInt64(b, int64(p.LayerStart))
	b = appendInt64(b, int64(p.LayerEnd))
	b = appendInt64(b, p.IssuedAt)
	b = appendInt64(b, p.ExpiresAt)
	b = append(b, p.Nonce[:]...)
	return b
}

func appendLenStr(b []byte, s string) []byte {
	// Netstring length prefix avoids integer narrowing casts (gosec G115, CWE-345).
	b = strconv.AppendInt(b, int64(len(s)), 10)
	b = append(b, ':')
	return append(b, s...)
}

func appendInt64(b []byte, v int64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	return append(b, buf[:]...)
}

// Verifier checks gateway-signed execution plans and tracks live nonces until expiry.
type Verifier struct {
	mu       sync.Mutex
	pub      ed25519.PublicKey
	peerID   string
	maxCache int
	seen     map[[16]byte]int64 // nonce -> expiresAt unix
}

// NewVerifier creates a plan Verifier pinned to gatewayPub and bound to peerID.
func NewVerifier(gatewayPub ed25519.PublicKey, peerID string, maxCache int) (*Verifier, error) {
	if len(gatewayPub) != ed25519.PublicKeySize || peerID == "" {
		return nil, ErrInvalidPlan
	}
	if maxCache <= 0 {
		maxCache = DefaultMaxCachedNonces
	}
	pubCopy := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pubCopy, gatewayPub)
	return &Verifier{
		pub:      pubCopy,
		peerID:   peerID,
		maxCache: maxCache,
		seen:     make(map[[16]byte]int64),
	}, nil
}

// Verify checks structure, peer binding, expiry/skew, Ed25519 signature, and
// records the nonce until expiry (failing closed if the cache is full).
func (v *Verifier) Verify(p Plan, sig []byte, nowUnix int64) error {
	if p.PlanID == "" || p.PeerID == "" || p.ModelSHA == "" || p.LayerStart < 0 || p.LayerEnd <= p.LayerStart {
		return ErrInvalidPlan
	}
	if len(p.PlanID) > MaxFieldBytes || len(p.PeerID) > MaxFieldBytes || len(p.ModelSHA) > MaxFieldBytes {
		return ErrInvalidPlan
	}
	if p.ExpiresAt <= p.IssuedAt || p.ExpiresAt-p.IssuedAt > MaxLifetimeSec {
		return ErrExpiredOrSkewed
	}
	if nowUnix > p.ExpiresAt+MaxClockSkewSec || p.IssuedAt > nowUnix+MaxClockSkewSec {
		return ErrExpiredOrSkewed
	}
	if p.PeerID != v.peerID {
		return ErrUnauthorizedPeer
	}
	// SECURITY: verify Ed25519 signature over length-prefixed tagged bytes (CWE-345, CWE-347).
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(v.pub, CanonicalBytes(p), sig) {
		return ErrBadSignature
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for nonce, exp := range v.seen {
		if nowUnix > exp+MaxClockSkewSec {
			delete(v.seen, nonce)
		}
	}
	if _, exists := v.seen[p.Nonce]; exists {
		return ErrReplay
	}
	// SECURITY: refuse when cache is full instead of forgetting live nonces (CWE-294).
	if len(v.seen) >= v.maxCache {
		return ErrReplayCacheFull
	}
	v.seen[p.Nonce] = p.ExpiresAt
	return nil
}
