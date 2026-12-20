// File: P2P-AI-Nodes/Go/embodiedpack/hybrid.go
// Purpose: the hybrid (Ed25519 + ML-DSA-65) signature envelope for embodied packs (NTI-106), the Go counterpart of
//
//	nexus-engine crates/nexus-pq-sign/src/hybrid.rs. The Rust writers (nexus-embodb and the NXDB body) now
//	publish "version 2" packs that carry three extra top-level fields, `pq_alg`, `pq_public_key` and
//	`pq_signature`, and sign one domain-separated message with BOTH schemes. Version 1 packs (Ed25519 only,
//	four top-level keys) keep their old meaning. This file holds the shared message builder, the ML-DSA-65
//	verifier, the require-post-quantum policy and an exported hybrid writer for Go tools and tests; the
//	envelope-version branch in Parse lives in embodiedpack.go.
//
// The message both v2 signatures cover (byte-for-byte identical to hybrid.rs `message`):
//
//	"NEXUS-HYBRID-SIG-V2\n" + domain + "\n" + ed25519_public_key_hex + "\n" + "ml-dsa-65" + "\n"
//	    + ml_dsa_65_public_key_hex + "\n" + payload
//
// For embodied packs the domain is the fixed label "nexus-embodb-pack" and the payload is the exact head bytes.
//
// Inputs / trust boundary: the envelope fields and payload are read from untrusted pack bytes (any network peer);
// the signer's own keys (in the writer path) are the caller's, loaded by the caller.
//
// Security controls:
//   - CWE-347 / NIST SI-7, SC-13 (hybrid AND): in v2 BOTH signatures must verify; either failing refuses the pack.
//     A quantum attacker who forges Ed25519 still needs an ML-DSA-65 forgery, and a flaw in the new ML-DSA path
//     still leaves the classical signature standing (secure if either scheme is).
//   - Key binding / no key substitution: both public keys are inside the signed message, so each signature vouches
//     for the other key; a victim's Ed25519 signature cannot be paired with an attacker's ML-DSA key.
//   - Downgrade (CWE-757): the v2 Ed25519 signature is over the prefixed message, not the bare payload, so stripping
//     the pq fields does NOT yield a valid v1 pack. `NEXUS_REQUIRE_PQ` (Policy.RequirePQ) additionally refuses v1.
//   - CWE-20 / CWE-400: exact lengths and lowercase hex are checked before any decoding or library call; a
//     half-present pq field set is malformed, never silently treated as v1 (that lives in Parse).
//   - CWE-636 (fail closed): an unrecognised NEXUS_REQUIRE_PQ value counts as ON, matching the Rust reader, so a
//     mistyped switch never silently leaves the downgrade path open.
//   - CWE-209 / CWE-532: no key or signature bytes in errors; fixed sentinel errors only.
//
// Dependencies: Go standard library only — crypto/ed25519, and crypto/mldsa (ML-DSA-65, FIPS 204), which is in the
// standard library from Go 1.26 (the module's toolchain is go1.27.x). No third-party post-quantum dependency is
// added, matching the "minimize dependencies" and "use vetted libraries only" rules.
package embodiedpack

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"time"
)

const (
	// SigDomain is the embodied-pack domain label that goes inside every hybrid message (pack.rs SIG_DOMAIN). It is
	// one fixed line of the signed message, so a signature made for one NEXUS format can never be replayed into
	// another (CWE-347, cross-format replay).
	SigDomain = "nexus-embodb-pack"
	// hybridPrefix is the first line of every v2 message (hybrid.rs MESSAGE_PREFIX). The trailing newline is part of
	// the constant.
	hybridPrefix = "NEXUS-HYBRID-SIG-V2\n"
	// PqAlg is the only post-quantum algorithm label accepted (hybrid.rs / mldsa.rs ALG). ML-DSA-65 is FIPS 204
	// category-3 (roughly AES-192-equivalent) post-quantum security.
	PqAlg = "ml-dsa-65"
	// pqPublicKeyHexLen is the hex length of an ML-DSA-65 public key (1952 bytes).
	pqPublicKeyHexLen = 3904
	// pqSignatureHexLen is the hex length of an ML-DSA-65 signature (3309 bytes).
	pqSignatureHexLen = 6618
	// RequirePQEnv is the operator switch that makes Parse refuse v1 (classical-only) packs (hybrid.rs REQUIRE_PQ_ENV).
	RequirePQEnv = "NEXUS_REQUIRE_PQ"
)

// mldsa65Set is the ML-DSA-65 parameter set, resolved once.
var mldsa65Set = mldsa.MLDSA65()

// isLowerHex reports whether s is exactly n characters of lowercase hex (0-9, a-f). Used for the v2 fields: in v2
// the Ed25519 public key and signature MUST be lowercase, because their exact text is part of the signed message
// (an upper-case variant would change the bytes and fail to verify), and the long pq fields cannot use Go's RE2
// regexp (its repeat count is capped at 1000). A plain scan is linear and allocation-free (no ReDoS, CWE-1333) and
// mirrors the Rust reader's is_lower_hex (hybrid.rs / mldsa.rs).
func isLowerHex(s string, n int) bool {
	if len(s) != n {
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

// ErrPQRequired is returned when the caller's policy asks for post-quantum signatures but the pack is v1
// (Ed25519-only). It is distinct from ErrBad so operators can tell a correct-but-classical pack apart from a
// tampered one; both still mean "rejected". Mirrors the Rust reader's `pq_required` refusal code.
var ErrPQRequired = errors.New("pq_required")

// Policy is what a verifier accepts.
type Policy struct {
	// RequirePQ refuses v1 (Ed25519-only) packs. Off by default so every existing v1 pack keeps verifying.
	RequirePQ bool
}

// PolicyFromEnv reads the operator's choice from NEXUS_REQUIRE_PQ.
//
// Unset, empty, "0", "false", "no" and "off" (any case, trimmed) mean off; every other value — including "1",
// "true", "yes", "on" and anything mistyped — means on.
//
// Security: fail closed (CWE-636). A mistyped switch must not silently leave the downgrade path open, and this must
// agree with the Rust reader so the two libraries never disagree about whether a v1 pack is acceptable.
func PolicyFromEnv() Policy {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(RequirePQEnv))) {
	case "", "0", "false", "no", "off":
		return Policy{RequirePQ: false}
	default:
		return Policy{RequirePQ: true}
	}
}

// hybridMessage builds the exact bytes both v2 signatures cover, byte-for-byte identical to hybrid.rs `message`.
//
// * domain - the format's fixed label (caller passes SigDomain for packs). * edPubHex - the Ed25519 public key as
// 64 lowercase hex. * pqPubHex - the ML-DSA-65 public key as 3904 lowercase hex. * payload - the signed bytes (the
// head text for packs).
//
// Security: the pq-algorithm line is the fixed constant PqAlg, not any caller-supplied text, so a verifier and a
// signer can never disagree on it (CWE-347). The caller guarantees domain is a single short ASCII line (SigDomain
// is a compile-time constant that satisfies this).
func hybridMessage(domain, edPubHex, pqPubHex string, payload []byte) []byte {
	var b strings.Builder
	b.Grow(len(hybridPrefix) + len(domain) + len(edPubHex) + len(PqAlg) + len(pqPubHex) + len(payload) + 4)
	b.WriteString(hybridPrefix)
	b.WriteString(domain)
	b.WriteByte('\n')
	b.WriteString(edPubHex)
	b.WriteByte('\n')
	b.WriteString(PqAlg)
	b.WriteByte('\n')
	b.WriteString(pqPubHex)
	b.WriteByte('\n')
	out := make([]byte, 0, b.Len()+len(payload))
	out = append(out, b.String()...)
	out = append(out, payload...)
	return out
}

// verifyMLDSA65 reports whether pqSigHex is a valid ML-DSA-65 signature of msg under pqPubHex.
//
// * pqPubHex - 3904 lowercase hex (checked by the caller). * msg - the signed bytes. * pqSigHex - 6618 lowercase
// hex (checked by the caller).
//
// Returns false on any decode or library error (fail closed, CWE-636). Uses the "pure" ML-DSA variant with an empty
// context (nil Options) to match the Rust aws-lc-rs signer, which also uses the empty context.
//
// Security: this runs only after the cheap shape checks (lengths, lowercase hex) and the classical Ed25519 check
// have passed, so malformed or already-rejected input never reaches the ML-DSA library (CWE-20).
func verifyMLDSA65(pqPubHex string, msg []byte, pqSigHex string) bool {
	pkBytes, err := hex.DecodeString(pqPubHex)
	if err != nil {
		return false
	}
	sig, err := hex.DecodeString(pqSigHex)
	if err != nil {
		return false
	}
	pk, err := mldsa.NewPublicKey(mldsa65Set, pkBytes)
	if err != nil {
		return false
	}
	// SECURITY: empty context (nil opts) = pure ML-DSA, the same variant the Rust writer uses (CWE-347).
	return mldsa.Verify(pk, msg, sig, nil) == nil
}

// SignHybrid builds and signs a v2 (hybrid) pack in the Rust writer's exact form: a canonical head, segments in
// Merkle order, then Ed25519 AND ML-DSA-65 over the NEXUS-HYBRID-SIG-V2 message. It is for Go-side tools and tests;
// NEXUS nodes normally export packs with `nexus-embodb pack-export`. The pack content may be v1 (atlas + skills) or
// v2 (app fingerprints and any of the five segments); the ENVELOPE is always v2 here.
//
// * ed - the publisher's Ed25519 key. * pq - the publisher's ML-DSA-65 key (must not be nil). * createdAt - Unix
// milliseconds. * apps - 1..64 app ids. * fps - optional app fingerprints (forces v2 pack content). * segs -
// segment name to JSON text; only names in Segments.
//
// Errors: ErrBad when the inputs would not make a valid pack (checked by re-parsing the result).
//
// Security: the result is verified with ParseWithPolicy and an explicit require-PQ policy before it is returned, so
// a writer can never emit a pack this very package would reject (self-check, NIST SI-7).
func SignHybrid(ed ed25519.PrivateKey, pq *mldsa.PrivateKey, createdAt int64, apps []string, fps []AppFP, segs map[string]string) ([]byte, error) {
	if pq == nil {
		return nil, ErrBad
	}
	format := Format
	if len(fps) > 0 {
		format = FormatV2
	}
	head, err := canonicalHead(Head{Format: format, CreatedAt: createdAt, Apps: apps, MerkleScheme: MerkleScheme, AppFPs: fps}, segs)
	if err != nil {
		return nil, err
	}
	edPubHex := hex.EncodeToString(ed.Public().(ed25519.PublicKey))
	pqPubHex := hex.EncodeToString(pq.PublicKey().Bytes())
	// SECURITY: both signatures over the same message, which names both keys (key binding, CWE-347).
	msg := hybridMessage(SigDomain, edPubHex, pqPubHex, []byte(head))
	edSig := ed25519.Sign(ed, msg)
	pqSig, err := pq.Sign(rand.Reader, msg, &mldsa.Options{})
	if err != nil {
		return nil, ErrBad
	}
	p := Pack{
		Head:        head,
		PublicKey:   edPubHex,
		Signature:   hex.EncodeToString(edSig),
		PqAlg:       PqAlg,
		PqPublicKey: pqPubHex,
		PqSignature: hex.EncodeToString(pqSig),
		Segments:    segs,
	}
	out, err := encodeCanonical(&p)
	if err != nil {
		return nil, err
	}
	// SECURITY: self-check with an explicit policy (not the environment), so the writer behaves the same whether or
	// not NEXUS_REQUIRE_PQ is set in this process (NIST SI-7).
	if _, err := ParseWithPolicy(out, 0, time.UnixMilli(createdAt), Policy{RequirePQ: true}); err != nil {
		return nil, err
	}
	return out, nil
}
