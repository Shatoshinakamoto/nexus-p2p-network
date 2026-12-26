package federation

// pay.go -- NSR-33f: pure cross-operator paid federation attestation constants, model digest,
// signer, and verifier (moved from package gateway pay_federation.go by ADR-051 R-3, PRC-F-28d,
// 2026-12-26; no behaviour change).
//
// Security controls:
//   - CWE-345 / CWE-347: verifies member public key hashes to memberID[:40] and Ed25519 signature
//     over caller-supplied canonical attestation bytes using hub-observed tokens and content hash.
//
// Dependencies: standard library only.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
)

const (
	// PayAttestFeature is the hub hello feature indicating attest_nonce support.
	PayAttestFeature = "pay_attest_v1"
	// PayCapacityField is the member capacity field advertising co-signed paid answers.
	PayCapacityField = "pay_attest"
	// PayNonceField is the fed_infer field carrying the paid job's nonce.
	PayNonceField = "attest_nonce"
	// PayResultField is the fed_infer result field carrying the member's hex Ed25519 signature.
	PayResultField = "member_attest"
	// PayPayoutOn enables member co-signing; PayPayoutOff keeps operator-only mode.
	PayPayoutOn  = "member"
	PayPayoutOff = "operator"
	// PayPayoutPrefix prefixes member operator payout keys ("fed-" + 40-hex member id).
	PayPayoutPrefix = "fed-"
)

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// PayModelDigest returns "sha256:" + sha256(model).
func PayModelDigest(model string) string {
	return "sha256:" + sha256HexBytes([]byte(model))
}

// PayCanonical builds the signed job attestation transcript (gateway passes jobAttestCanonical).
type PayCanonical func(requestID, nonce, modelDigest string, completion int, contentSHA256 string) []byte

// PaySign signs one paid federated answer with the member's Ed25519 key.
func PaySign(priv ed25519.PrivateKey, canonical PayCanonical, requestID, nonce, model string, completion int, content string) string {
	msg := canonical(requestID, nonce, PayModelDigest(model), completion, sha256HexBytes([]byte(content)))
	return hex.EncodeToString(ed25519.Sign(priv, msg))
}

// PayVerify checks a member's co-signature on a paid answer and returns the attestation map on
// success, or nil on any mismatch.
func PayVerify(canonical PayCanonical, nonceRe, jobIDRe *regexp.Regexp, memberID, pubHex, requestID, nonce, model string, completion int, content, sigHex string) map[string]any {
	pub, err1 := hex.DecodeString(pubHex)
	sig, err2 := hex.DecodeString(sigHex)
	if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize ||
		!nonceRe.MatchString(nonce) || !jobIDRe.MatchString(requestID) || completion < 0 {
		return nil
	}
	if sha256HexBytes(pub)[:40] != memberID {
		return nil
	}
	digest, sum := PayModelDigest(model), sha256HexBytes([]byte(content))
	if !ed25519.Verify(ed25519.PublicKey(pub), canonical(requestID, nonce, digest, completion, sum), sig) {
		return nil
	}
	return map[string]any{
		"peer_id":       memberID,
		"public_key":    hex.EncodeToString(pub),
		"job_id":        requestID,
		"nonce":         nonce,
		"model_digest":  digest,
		"tokens":        completion,
		"result_sha256": sum,
		"signature":     sigHex,
	}
}
