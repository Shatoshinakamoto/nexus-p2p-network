package master

// grants_verify.go -- ADR-051 R-3 leaf slice extracted from gateway/master_grants.go (PRC-F-28d).
//
// Purpose: pure Ed25519 verification of bearer-less master grant headers and per-request session-key
// possession proofs without HTTP server state.
// Inputs / trust boundaries: raw header strings and request bytes are untrusted caller input.
// Security controls:
//   - Pinned master grant keys only (CWE-347, NIST IA-3, SC-13).
//   - Domain-separated signatures over grant payload and method/path/time/nonce/body-hash/grant-id.
//   - Closed JSON shape (`DisallowUnknownFields`, trailing tokens refused, CWE-20).
//   - Scope strictly restricted to `observe` or `propose` (`apply` is never accepted, NIST AC-6).
//   - Bounded header length, 30-day grant lifetime, and +/-60 s request window (CWE-294, CWE-400).
// Dependencies: Go standard library only.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

const (
	// GrantDomain separates master grant signatures from every other Ed25519 domain.
	GrantDomain = "P2P-AI-MASTER-GRANT-V1\n"
	// RequestDomain separates per-request possession proofs from every other Ed25519 domain.
	RequestDomain = "P2P-AI-MASTER-REQ-V1\n"
	// GrantMaxLife bounds a single grant's validity window to 30 days.
	GrantMaxLife = 30 * 24 * 3600
	// ReqWindow is the +/-60 second clock tolerance for per-request proofs.
	ReqWindow = 60
	// NonceMax caps the in-memory replay cache.
	NonceMax = 4096
	// BodyMax caps the request body bytes hashed for possession verification.
	BodyMax = 16 << 10
	// GrantHeaderMaxLen caps the raw X-P2P-Master-Grant header length.
	GrantHeaderMaxLen = 2048
)

var (
	// GrantIDRe matches `g-` followed by 16 lowercase hex characters.
	GrantIDRe = regexp.MustCompile(`^g-[0-9a-f]{16}$`)
	// NonceRe matches a 32-char lowercase hex nonce.
	NonceRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// Grant is the closed payload shape carried by X-P2P-Master-Grant.
type Grant struct {
	V          int    `json:"v"`
	ID         string `json:"id"`
	Gateway    string `json:"gateway"`
	Scope      string `json:"scope"`
	SessionKey string `json:"session_key"`
	NotBefore  int64  `json:"not_before"`
	Expires    int64  `json:"expires"`
}

// VerifyGrant decodes and validates a signed X-P2P-Master-Grant header against pinned public keys.
// Revocation checks stay in the caller's locked state map.
func VerifyGrant(h string, pinned []ed25519.PublicKey) (Grant, bool) {
	var gr Grant
	p, s, ok := strings.Cut(h, ".")
	if !ok || len(h) > GrantHeaderMaxLen {
		return gr, false
	}
	payload, err1 := base64.RawURLEncoding.DecodeString(p)
	sig, err2 := hex.DecodeString(s)
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize {
		return gr, false
	}
	msg := append([]byte(GrantDomain), payload...)
	verified := false
	for _, k := range pinned {
		if ed25519.Verify(k, msg, sig) {
			verified = true
			break
		}
	}
	if !verified {
		return gr, false
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if dec.Decode(&gr) != nil || dec.More() {
		return gr, false
	}
	if gr.V != 1 || !GrantIDRe.MatchString(gr.ID) || (gr.Scope != "observe" && gr.Scope != "propose") ||
		!Hex64Re.MatchString(gr.SessionKey) || gr.Gateway == "" || gr.Expires <= gr.NotBefore ||
		gr.Expires-gr.NotBefore > GrantMaxLife {
		return gr, false
	}
	return gr, true
}

// VerifyRequestProof checks the timestamp, nonce shape, and Ed25519 session-key signature of
// X-P2P-Master-Request. On success it returns `(timestamp, nonce, true)`.
func VerifyRequestProof(gr Grant, h, method, path string, body []byte, now int64) (int64, string, bool) {
	parts := strings.Split(h, ".")
	if len(parts) != 3 || !NonceRe.MatchString(parts[1]) {
		return 0, "", false
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	sig, err2 := hex.DecodeString(parts[2])
	if err != nil || err2 != nil || len(sig) != ed25519.SignatureSize || ts < now-ReqWindow || ts > now+ReqWindow {
		return 0, "", false
	}
	pub, err := hex.DecodeString(gr.SessionKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return 0, "", false
	}
	sum := sha256.Sum256(body)
	msg := RequestDomain + method + "\n" + path + "\n" + parts[0] + "\n" + parts[1] + "\n" + hex.EncodeToString(sum[:]) + "\n" + gr.ID
	if !ed25519.Verify(ed25519.PublicKey(pub), []byte(msg), sig) {
		return 0, "", false
	}
	return ts, parts[1], true
}
