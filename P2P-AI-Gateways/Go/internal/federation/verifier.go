package federation

// verifier.go -- pure Ed25519 federation command-envelope verifier with bounded replay cache
// (moved from package gateway federation_member.go by ADR-051 R-3, PRC-F-28d, 2026-12-26;
// no behaviour change).
//
// Security controls:
//   - CWE-20 / CWE-345 / CWE-294 / CWE-770: strict base64 (CR/LF refused), Ed25519 verification
//     against pinned hub keys, decoded-nonce replay cache failing closed when full, wrap-safe TTL
//     and clock-skew checks.
//
// Dependencies: standard library only.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
)

// EnvelopeBytesBuilder builds the tagged NODE-SPEC 3.1 signing transcript.
type EnvelopeBytesBuilder func(tag []byte, gatewayID string, issued, expires int64, nonce, payload []byte) []byte

// VerifierConfig configures pinned limits and transcript formatting for Verifier.
type VerifierConfig struct {
	MaxBytes     int
	MaxTTL       int64
	MaxSkew      int64
	ReplayCap    int
	CmdTag       []byte
	BuildMessage EnvelopeBytesBuilder
}

// Verifier checks hub command envelopes against pinned Ed25519 hub keys.
type Verifier struct {
	keys []ed25519.PublicKey
	cfg  VerifierConfig
	mu   sync.Mutex
	seen map[string]int64
}

// NewVerifier parses hex Ed25519 public keys and initializes an empty replay cache.
func NewVerifier(hexKeys []string, cfg VerifierConfig) (*Verifier, error) {
	v := &Verifier{cfg: cfg, seen: map[string]int64{}}
	for _, k := range hexKeys {
		b, err := hex.DecodeString(k)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, errors.New("bad hub key")
		}
		v.keys = append(v.keys, ed25519.PublicKey(b))
	}
	return v, nil
}

// Keys returns a copy of the verifier's pinned Ed25519 hub public keys.
func (v *Verifier) Keys() []ed25519.PublicKey {
	return append([]ed25519.PublicKey(nil), v.keys...)
}

// SeenCount returns the number of entries currently held in the replay cache.
func (v *Verifier) SeenCount() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.seen)
}

// FillSeenForTest populates replay-cache entries up to count with the given expiry.
func (v *Verifier) SetSeenExpiry(nonceHex string, expires int64) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.seen[nonceHex] = expires
}

// SetAllSeenExpiry updates the expiry timestamp of all existing replay-cache entries.
func (v *Verifier) SetAllSeenExpiry(expires int64) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for k := range v.seen {
		v.seen[k] = expires
	}
}

// Verify returns the decoded command payload of raw, or a fixed error code.
func (v *Verifier) Verify(raw []byte, hubID string, now int64) (map[string]any, string) {
	e, ok := ParseEnvelope(raw)
	if !ok {
		return nil, "invalid_argument"
	}
	nonce, err1 := hex.DecodeString(e.NonceHex)
	sig, err2 := hex.DecodeString(e.SignatureHex)
	payload, err3 := base64.StdEncoding.Strict().DecodeString(e.PayloadB64)
	if err1 != nil || err2 != nil || err3 != nil || strings.ContainsAny(e.PayloadB64, "\r\n") ||
		len(nonce) < 16 || len(nonce) > 64 || len(sig) != ed25519.SignatureSize {
		return nil, "invalid_argument"
	}
	if hubID == "" || e.GatewayID != hubID {
		return nil, "untrusted_hub"
	}
	if e.IssuedAtUnix < 0 || e.ExpiresAtUnix <= e.IssuedAtUnix || e.ExpiresAtUnix-e.IssuedAtUnix > v.cfg.MaxTTL {
		return nil, "ttl_too_long"
	}
	if e.IssuedAtUnix > now+v.cfg.MaxSkew {
		return nil, "from_future"
	}
	if now >= e.ExpiresAtUnix {
		return nil, "expired"
	}
	if len(payload) > v.cfg.MaxBytes {
		return nil, "too_large"
	}
	msg := v.cfg.BuildMessage(v.cfg.CmdTag, e.GatewayID, e.IssuedAtUnix, e.ExpiresAtUnix, nonce, payload)
	good := false
	for _, k := range v.keys {
		good = good || ed25519.Verify(k, msg, sig)
	}
	if !good {
		return nil, "bad_signature"
	}
	key := hex.EncodeToString(nonce)
	v.mu.Lock()
	if _, dup := v.seen[key]; dup {
		v.mu.Unlock()
		return nil, "replay"
	}
	if len(v.seen) >= v.cfg.ReplayCap {
		for n, exp := range v.seen {
			if exp <= now {
				delete(v.seen, n)
			}
		}
	}
	if len(v.seen) >= v.cfg.ReplayCap {
		v.mu.Unlock()
		return nil, "replay_cache_full"
	}
	v.seen[key] = e.ExpiresAtUnix
	v.mu.Unlock()
	var cmd map[string]any
	if json.Unmarshal(payload, &cmd) != nil || cmd == nil {
		return nil, "invalid_argument"
	}
	if e.CommandID != "" && cmd["command_id"] != e.CommandID {
		return nil, "invalid_argument"
	}
	return cmd, ""
}
