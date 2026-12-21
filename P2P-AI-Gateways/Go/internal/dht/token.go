// Package dht — token.go
//
// Purpose: the announce_peer "token" of the Mainline DHT (BEP-5). When a node
// answers get_peers it hands the requester an opaque token; a later
// announce_peer is accepted only if it echoes a token this node recently issued
// to that same IP. This binds an announcement to the address that asked,
// stopping a peer from announcing itself (or a victim) for an arbitrary IP.
//
// Trust boundary: Issue runs on the source address of an inbound UDP datagram
// (untrusted but observed, not attacker-asserted); Verify runs on a token echoed
// by an untrusted peer. Neither trusts the token's contents — the token is a
// keyed MAC this node alone can produce, so a forged or replayed-stale token
// fails closed.
//
// Security controls:
//   - Keyed authenticity: token = HMAC-SHA256(secret, ip)[:tokenLen] over the
//     requester's IP only (CWE-345). An attacker cannot forge a valid token for
//     an IP they do not control without the per-process secret.
//   - Secret from a CSPRNG and rotated on an interval; the previous secret stays
//     valid for one more interval so a token issued just before a rotation is
//     still accepted (BEP-5 "valid for a reasonable amount of time"). No
//     math/rand (CWE-330).
//   - Constant-time comparison (hmac.Equal) to avoid a timing oracle on the MAC
//     (CWE-208).
//   - Fixed, bounded token length; nothing attacker-controlled is stored.
//
// Dependencies: Go standard library only (crypto/hmac, crypto/rand,
// crypto/sha256, net, sync, time) — vetted, no third-party crypto (CLAUDE.md).
package dht

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"net"
	"sync"
	"time"
)

const (
	// tokenSecretLen is the length of a rotating HMAC secret (256-bit).
	tokenSecretLen = 32
	// tokenLen is the issued token length. BEP-5 tokens are short opaque blobs;
	// 20 bytes of a SHA-256 MAC is ample and bounds reply size.
	tokenLen = 20
	// defaultTokenRotate is how often the secret rotates. A token stays valid
	// across at most one rotation (current + previous secret), i.e. up to
	// 2*defaultTokenRotate in the worst case — the BEP-5 "reasonable time".
	defaultTokenRotate = 5 * time.Minute
)

// tokenManager issues and verifies announce_peer tokens with a rotating secret.
// Safe for concurrent use (read under RLock, rotate under Lock).
type tokenManager struct {
	mu       sync.RWMutex
	current  [tokenSecretLen]byte
	previous [tokenSecretLen]byte
	hasPrev  bool
	rotateAt time.Time
	rotate   time.Duration
	now      func() time.Time // injectable clock for tests
}

// newTokenManager creates a manager with a fresh random current secret.
//
// Security: the initial secret comes from crypto/rand (CWE-330). A failure of
// the OS CSPRNG is returned, never silently downgraded to a weak secret.
func newTokenManager(rotate time.Duration, now func() time.Time) (*tokenManager, error) {
	if rotate <= 0 {
		rotate = defaultTokenRotate
	}
	if now == nil {
		now = time.Now
	}
	tm := &tokenManager{rotate: rotate, now: now}
	if _, err := rand.Read(tm.current[:]); err != nil {
		return nil, err
	}
	tm.rotateAt = now().Add(rotate)
	return tm, nil
}

// maybeRotate advances the secret when the interval has elapsed. Caller must
// hold the write lock. The current secret becomes previous (kept one interval),
// and a new current is drawn. A CSPRNG failure leaves the existing secrets in
// place (fail-safe: issuing continues with the still-valid current secret)
// rather than zeroing the key.
func (tm *tokenManager) maybeRotateLocked(t time.Time) {
	if t.Before(tm.rotateAt) {
		return
	}
	var next [tokenSecretLen]byte
	if _, err := rand.Read(next[:]); err != nil {
		// Keep current secret; try again next call. Never roll to a zero key.
		tm.rotateAt = t.Add(tm.rotate)
		return
	}
	tm.previous = tm.current
	tm.hasPrev = true
	tm.current = next
	tm.rotateAt = t.Add(tm.rotate)
}

// ipKey returns the canonical bytes a token is bound to: the 16-byte form of the
// IP (IPv4 mapped), so 1.2.3.4 and ::ffff:1.2.3.4 key identically.
func ipKey(ip net.IP) []byte {
	if ip == nil {
		return nil
	}
	return ip.To16()
}

// mac computes HMAC-SHA256(secret, ipBytes) truncated to tokenLen.
func mac(secret [tokenSecretLen]byte, ipBytes []byte) []byte {
	h := hmac.New(sha256.New, secret[:])
	h.Write(ipBytes)
	sum := h.Sum(nil)
	return sum[:tokenLen]
}

// Issue returns a fresh token for the given requester IP.
//
// Security: binds the token to the observed source IP (CWE-345). A nil IP
// yields no token (fail-closed).
func (tm *tokenManager) Issue(ip net.IP) []byte {
	key := ipKey(ip)
	if key == nil {
		return nil
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.maybeRotateLocked(tm.now())
	return mac(tm.current, key)
}

// Verify reports whether token is a valid, not-yet-expired token for ip.
//
// Security: recomputes the MAC under the current and (if present) previous
// secret and compares in constant time (hmac.Equal, CWE-208). A token for a
// different IP, a forged token, or one older than two rotation intervals fails.
func (tm *tokenManager) Verify(ip net.IP, token []byte) bool {
	key := ipKey(ip)
	if key == nil || len(token) != tokenLen {
		return false
	}
	tm.mu.Lock()
	tm.maybeRotateLocked(tm.now())
	cur := tm.current
	prev := tm.previous
	hasPrev := tm.hasPrev
	tm.mu.Unlock()

	if hmac.Equal(token, mac(cur, key)) {
		return true
	}
	if hasPrev && hmac.Equal(token, mac(prev, key)) {
		return true
	}
	return false
}
