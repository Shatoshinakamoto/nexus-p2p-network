// Package embodiedpack reads and verifies NEXUS embodied packs (format `nexus-embodb-pack-v1`, nexus-engine
// crates/nexus-embodb/src/pack.rs, roadmap EMB-14) for the P2P-AI network: the gateway's skill and atlas commons
// (EMB-40, docs/roadmap/EMBODIED-NETWORK-PLAN.md) checks every pack with it before storing, and a node can check a
// pack it fetched before handing it to `nexus-embodb pack-import`.
//
// It is a public package of the node module because the gateway is a separate module (same layout as labattest).
//
// Format v2 (pack_v2.rs, rows ENW-11, EMB-45, ENW-14) adds head `app_fps` and segments recipes/sounds/vocal; v2.go
// checks those fields and, with CheckContent, the v2 segment contents (no values in recipes, signed speaker consent
// for anything voice-derived).
//
// Format, as written by the Rust crate (JSON):
//
//	{"head": "<JSON text>", "public_key": hex64, "signature": hex128, "segments": {"atlas": "<JSON text>", ...}}
//
// The Ed25519 signature covers the exact bytes of `head`. The head lists each segment's name, byte length and
// SHA-256, plus an RFC 6962-style Merkle root over the segments in name order (leaf = SHA-256(0x00 || name || 0x00
// || digest), node = SHA-256(0x01 || left || right)). `segments` may carry a subset of the head's segments (a peer
// may fetch only `skills`); each one present must match its head entry.
//
// Inputs / trust boundary: the pack bytes are untrusted (any network peer). After verification the publisher is
// known, but the segment contents stay untrusted data: this package never interprets them.
//
// Security controls:
//   - CWE-347 / CWE-345 / NIST SI-7: the signature is checked over the exact head bytes BEFORE the head is parsed;
//     then format, Merkle scheme, Merkle root and every present segment's length and SHA-256.
//   - CWE-20: the head must re-encode to exactly the signed bytes (canonical form), so a head the Rust reader would
//     refuse (different key case, duplicate keys, extra fields) is refused here too; app ids use the Rust allow-list
//     (`[A-Za-z0-9._:-]{1,64}`), 1-64 apps, known segment names in strict order, no duplicates.
//   - CWE-400: the whole pack, the head and each segment are size-capped before any parsing.
//   - Replay/time: a head stamped more than 5 minutes in the future is refused (same skew as the Rust reader).
//   - This package does not decide trust: callers pass the publisher keys they accept (deny by default).
//
// Dependencies: Go standard library only (crypto/ed25519, crypto/sha256, encoding/json).
package embodiedpack

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

const (
	// Format is the v1 pack format label (atlas + skills).
	Format = "nexus-embodb-pack-v1"
	// FormatV2 adds app fingerprints in the head (ENW-11) and the recipes, sounds and vocal segments (EMB-45,
	// ENW-14); nexus-engine crates/nexus-embodb/src/pack_v2.rs. Both formats are accepted; see v2.go.
	FormatV2 = "nexus-embodb-pack-v2"
	// MerkleScheme is the only Merkle scheme label accepted.
	MerkleScheme = "sha256-rfc6962-v1"
	// MaxPackBytes is the Rust format's own limit on a pack file (64 MiB). Callers may use a smaller one.
	MaxPackBytes = 64 << 20
	// MaxHeadBytes bounds the signed head text.
	MaxHeadBytes = 1 << 20
	// MaxApps is the most apps one pack may cover.
	MaxApps = 64
	// skew is the allowed clock difference for the "not in the future" check.
	skew = 5 * time.Minute
)

// Segments lists every segment name a pack may carry, in Merkle order (pack_v2.rs). A v1 pack may carry only
// SegmentsV1.
var Segments = []string{"atlas", "recipes", "skills", "sounds", "vocal"}

// SegmentsV1 are the segments of format v1 (pack.rs SEGMENTS).
var SegmentsV1 = []string{"atlas", "skills"}

var (
	appRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ErrBad is returned for any malformed, tampered or oversize pack. The reason is deliberately not detailed to the
// caller of a network API (CWE-209); tests use Check for the reason.
var ErrBad = errors.New("bad_pack")

// ErrUntrusted is returned when the signature is good but the publisher is not in the caller's trusted list.
var ErrUntrusted = errors.New("untrusted_publisher")

// Pack is the file as written. The three `pq_*` fields are present only in a v2 (hybrid) envelope and omitted from a
// v1 one (`omitempty`), so a v1 pack still serialises to exactly four top-level keys and the canonical/subset
// re-encodes keep their old byte form. See hybrid.go and ParseWithPolicy for the envelope-version rules.
type Pack struct {
	Head      string `json:"head"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
	// PqAlg is "ml-dsa-65" in a v2 envelope, absent in v1.
	PqAlg string `json:"pq_alg,omitempty"`
	// PqPublicKey is the ML-DSA-65 public key (3904 lowercase hex) in a v2 envelope, absent in v1.
	PqPublicKey string `json:"pq_public_key,omitempty"`
	// PqSignature is the ML-DSA-65 signature (6618 lowercase hex) in a v2 envelope, absent in v1.
	PqSignature string            `json:"pq_signature,omitempty"`
	Segments    map[string]string `json:"segments"`
}

// Head is the signed head. Field order matches the Rust struct, which the canonical check relies on.
type Head struct {
	Format       string       `json:"format"`
	CreatedAt    int64        `json:"created_at"`
	Apps         []string     `json:"apps"`
	Segments     []SegmentRef `json:"segments"`
	MerkleScheme string       `json:"merkle_scheme"`
	MerkleRoot   string       `json:"merkle_root"`
	// AppFPs (v2 only, omitted when empty) pin what "app version" means: one fingerprint per listed app (ENW-11).
	AppFPs []AppFP `json:"app_fps,omitempty"`
}

// SegmentRef is one segment entry of the head.
type SegmentRef struct {
	Name   string `json:"name"`
	Bytes  uint64 `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// Verified is the result of a successful Parse.
type Verified struct {
	Pack Pack
	Head Head
	// Publisher is the lower-case hex Ed25519 public key that signed the head.
	Publisher string
	// ID is a stable id for this exact signed head: hex SHA-256 of head || 0x00 || signature, first 32 characters.
	ID string
	// Hybrid is true when the pack carried a v2 (Ed25519 + ML-DSA-65) envelope that both signatures verified.
	Hybrid bool
	// PqPublicKey is the lower-case hex ML-DSA-65 public key for a hybrid pack, or "" for a v1 pack.
	PqPublicKey string
}

// Parse decodes and verifies a pack without deciding trust, under the policy read from the environment
// (NEXUS_REQUIRE_PQ). It accepts both v1 (Ed25519-only, four top-level keys) and v2 (hybrid Ed25519 + ML-DSA-65,
// seven top-level keys) envelopes. The signature is used in the function below.
//
// * raw - the pack file bytes (untrusted). * maxBytes - the caller's size cap (<= MaxPackBytes; 0 means
// MaxPackBytes). * now - the current time (for the future-stamp check).
//
// Errors: ErrBad for anything malformed, tampered or oversize; ErrPQRequired when the environment asks for
// post-quantum signatures and the pack is v1.
func Parse(raw []byte, maxBytes int, now time.Time) (*Verified, error) {
	return ParseWithPolicy(raw, maxBytes, now, PolicyFromEnv())
}

// ParseWithPolicy is Parse with an explicit policy instead of the environment, for callers (and this package's own
// writers) that must not depend on a process-wide switch.
//
// Security: see the package comment and hybrid.go. For a v1 pack the Ed25519 signature is verified over the exact
// head bytes before the head is parsed (CWE-347). For a v2 pack both signatures are verified over the
// NEXUS-HYBRID-SIG-V2 message (which binds both public keys) and BOTH must pass (hybrid AND, CWE-347, NIST SI-7,
// SC-13). A half-present pq field set is malformed, never silently read as v1 (anti-downgrade, CWE-757).
func ParseWithPolicy(raw []byte, maxBytes int, now time.Time, policy Policy) (*Verified, error) {
	if maxBytes <= 0 || maxBytes > MaxPackBytes {
		maxBytes = MaxPackBytes
	}
	// SECURITY: size cap before any parsing (CWE-400).
	if len(raw) == 0 || len(raw) > maxBytes {
		return nil, ErrBad
	}
	// SECURITY: exact top-level key set, case-sensitive like serde (CWE-20). encoding/json alone would match
	// "Head" to `head` and ignore unknown keys. The number of pq fields present selects the envelope version: a
	// partial set (1 or 2) is refused so stripping fields can never downgrade a v2 pack to a v1 read (CWE-757).
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, ErrBad
	}
	always := []string{"head", "public_key", "signature", "segments"}
	pqKeys := []string{"pq_alg", "pq_public_key", "pq_signature"}
	for _, k := range always {
		if _, ok := top[k]; !ok {
			return nil, ErrBad
		}
	}
	pqPresent := 0
	for _, k := range pqKeys {
		if _, ok := top[k]; ok {
			pqPresent++
		}
	}
	hybrid := pqPresent == 3
	switch {
	case pqPresent == 0 && len(top) != 4: // v1: exactly head, public_key, signature, segments
		return nil, ErrBad
	case hybrid && len(top) != 7: // v2: the four above plus the three pq fields
		return nil, ErrBad
	case pqPresent != 0 && !hybrid: // a partial pq set is malformed, never "v1"
		return nil, ErrBad
	}
	var p Pack
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, ErrBad
	}
	if len(p.Head) == 0 || len(p.Head) > MaxHeadBytes || len(p.PublicKey) != 64 || len(p.Signature) != 128 {
		return nil, ErrBad
	}
	pk, err := hex.DecodeString(p.PublicKey)
	if err != nil || len(pk) != ed25519.PublicKeySize {
		return nil, ErrBad
	}
	sig, err := hex.DecodeString(p.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrBad
	}
	if hybrid {
		// SECURITY: shape checks before any ML-DSA library call (CWE-20, CWE-400). In v2 the Ed25519 public key and
		// signature MUST be lowercase hex, because their exact text is part of the signed message; the pq fields are
		// exact-length lowercase hex. The algorithm label is pinned.
		if p.PqAlg != PqAlg || !isLowerHex(p.PublicKey, 64) || !isLowerHex(p.Signature, 128) ||
			!isLowerHex(p.PqPublicKey, pqPublicKeyHexLen) || !isLowerHex(p.PqSignature, pqSignatureHexLen) {
			return nil, ErrBad
		}
		msg := hybridMessage(SigDomain, p.PublicKey, p.PqPublicKey, []byte(p.Head))
		// SECURITY: BOTH signatures over the message, which names both keys; the cheap classical check runs first,
		// then ML-DSA-65, and either failing refuses the pack (hybrid AND, CWE-347, NIST SI-7).
		if !ed25519.Verify(ed25519.PublicKey(pk), msg, sig) {
			return nil, ErrBad
		}
		if !verifyMLDSA65(p.PqPublicKey, msg, p.PqSignature) {
			return nil, ErrBad
		}
	} else {
		// SECURITY: v1 downgrade guard — refuse a classical-only pack when the policy asks for post-quantum, before
		// any signature work (fail closed, matches the Rust reader).
		if policy.RequirePQ {
			return nil, ErrPQRequired
		}
		// SECURITY: signature first, over the exact head bytes, before they are parsed (CWE-347, NIST SI-7).
		if !ed25519.Verify(ed25519.PublicKey(pk), []byte(p.Head), sig) {
			return nil, ErrBad
		}
	}
	h, err := parseHead(p.Head, now)
	if err != nil {
		return nil, err
	}
	// Every present segment must be listed and match its digest and length.
	for name, text := range p.Segments {
		if !segmentMatches(h, name, text) {
			return nil, ErrBad
		}
	}
	sum := sha256.New()
	sum.Write([]byte(p.Head))
	sum.Write([]byte{0})
	sum.Write(sig)
	v := &Verified{
		Pack:      p,
		Head:      *h,
		Publisher: strings.ToLower(p.PublicKey),
		ID:        hex.EncodeToString(sum.Sum(nil))[:32],
		Hybrid:    hybrid,
	}
	if hybrid {
		v.PqPublicKey = strings.ToLower(p.PqPublicKey)
	}
	return v, nil
}

// parseHead parses the signed head text and checks it is canonical and well formed.
func parseHead(text string, now time.Time) (*Head, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	var h Head
	if err := dec.Decode(&h); err != nil {
		return nil, ErrBad
	}
	// SECURITY: the head must be exactly the bytes serde writes for these values (canonical form), so key-case
	// tricks, duplicate keys or trailing data cannot make Go and Rust readers disagree (CWE-20, CWE-436).
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(&h); err != nil || strings.TrimSuffix(buf.String(), "\n") != text {
		return nil, ErrBad
	}
	if (h.Format != Format && h.Format != FormatV2) || h.MerkleScheme != MerkleScheme {
		return nil, ErrBad
	}
	// SECURITY: a v1 head may not carry v2 fields, so a v1-only reader never meets them (CWE-436).
	if h.Format == Format && len(h.AppFPs) > 0 {
		return nil, ErrBad
	}
	// SECURITY: a head stamped in the future is refused (replay of pre-dated packs; same skew as the Rust reader).
	if h.CreatedAt <= 0 || h.CreatedAt > now.Add(skew).UnixMilli() {
		return nil, ErrBad
	}
	if len(h.Apps) == 0 || len(h.Apps) > MaxApps {
		return nil, ErrBad
	}
	for _, a := range h.Apps {
		if !appRe.MatchString(a) {
			return nil, ErrBad
		}
	}
	// Segments: known names, strictly in Merkle order (so no duplicates), sane sizes, hex digests.
	last := -1
	leaves := make([]leaf, 0, len(h.Segments))
	for _, r := range h.Segments {
		pos := indexOf(Segments, r.Name)
		if h.Format == Format && indexOf(SegmentsV1, r.Name) < 0 {
			return nil, ErrBad
		}
		if pos < 0 || pos <= last || r.Bytes > MaxPackBytes || !hex64.MatchString(r.SHA256) {
			return nil, ErrBad
		}
		last = pos
		d, _ := hex.DecodeString(r.SHA256)
		var a [32]byte
		copy(a[:], d)
		leaves = append(leaves, leaf{r.Name, a})
	}
	if err := checkAppFPs(h.Apps, h.AppFPs); err != nil {
		return nil, err
	}
	if len(leaves) == 0 || !hex64.MatchString(h.MerkleRoot) {
		return nil, ErrBad
	}
	root := MerkleRoot(leaves)
	if hex.EncodeToString(root[:]) != h.MerkleRoot {
		return nil, ErrBad
	}
	return &h, nil
}

// leaf is one (name, digest) Merkle leaf.
type leaf struct {
	name string
	d    [32]byte
}

// MerkleRoot computes the RFC 6962-style root the Rust writer uses over (name, digest) leaves in order.
// An empty list hashes to SHA-256 of nothing.
func MerkleRoot(l []leaf) [32]byte {
	hs := make([][32]byte, len(l))
	for i, x := range l {
		s := sha256.New()
		s.Write([]byte{0})
		s.Write([]byte(x.name))
		s.Write([]byte{0})
		s.Write(x.d[:])
		copy(hs[i][:], s.Sum(nil))
	}
	return tree(hs)
}

func tree(l [][32]byte) [32]byte {
	switch len(l) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return l[0]
	}
	k := 1
	for k*2 < len(l) {
		k *= 2
	}
	a, b := tree(l[:k]), tree(l[k:])
	s := sha256.New()
	s.Write([]byte{1})
	s.Write(a[:])
	s.Write(b[:])
	var out [32]byte
	copy(out[:], s.Sum(nil))
	return out
}

// segmentMatches reports whether a present segment is listed in the head with the same length and digest.
func segmentMatches(h *Head, name, text string) bool {
	for _, r := range h.Segments {
		if r.Name == name {
			d := sha256.Sum256([]byte(text))
			return r.Bytes == uint64(len(text)) && hex.EncodeToString(d[:]) == r.SHA256
		}
	}
	return false
}

// Trusted checks that a verified pack's publisher is in `trusted` (hex keys, any case). Deny by default: an empty
// list trusts nobody.
//
// Errors: ErrUntrusted.
func (v *Verified) Trusted(trusted []string) error {
	for _, k := range trusted {
		if strings.EqualFold(strings.TrimSpace(k), v.Publisher) {
			return nil
		}
	}
	return ErrUntrusted
}

// Subset returns the pack JSON with only the named segments kept (the head and signature are unchanged, so the
// result still verifies: the Rust reader accepts a subset). Unknown names are ignored.
func (v *Verified) Subset(names ...string) ([]byte, error) {
	p := v.Pack
	keep := map[string]string{}
	for _, n := range names {
		if t, ok := v.Pack.Segments[n]; ok {
			keep[n] = t
		}
	}
	p.Segments = keep
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(&p); err != nil {
		return nil, ErrBad
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func indexOf(l []string, s string) int {
	for i, x := range l {
		if x == s {
			return i
		}
	}
	return -1
}

// Sign builds and signs a pack in the Rust writer's exact form (canonical head, segments in Merkle order). It is
// used by tests and tools of the network side; NEXUS nodes normally export packs with `nexus-embodb pack-export`.
//
// * priv - the publisher's Ed25519 key. * createdAt - Unix milliseconds. * apps - 1-64 app ids.
// * segs - segment name to JSON text; only names in Segments.
//
// Errors: ErrBad when the inputs would not make a valid pack (checked by parsing the result).
func Sign(priv ed25519.PrivateKey, createdAt int64, apps []string, segs map[string]string) ([]byte, error) {
	return sign(priv, Head{Format: Format, CreatedAt: createdAt, Apps: apps, MerkleScheme: MerkleScheme}, segs)
}

// SignV2 is Sign for format v2: optional app fingerprints and any of the five segments (tests and tools).
func SignV2(priv ed25519.PrivateKey, createdAt int64, apps []string, fps []AppFP, segs map[string]string) ([]byte, error) {
	return sign(priv, Head{Format: FormatV2, CreatedAt: createdAt, Apps: apps, MerkleScheme: MerkleScheme, AppFPs: fps}, segs)
}

func sign(priv ed25519.PrivateKey, h Head, segs map[string]string) ([]byte, error) {
	head, err := canonicalHead(h, segs)
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	// v1 envelope: Ed25519 over the bare head bytes (byte-for-byte what the Rust writer wrote before NTI-106).
	p := Pack{Head: head, PublicKey: hex.EncodeToString(pub), Signature: hex.EncodeToString(ed25519.Sign(priv, []byte(head))), Segments: segs}
	out, err := encodeCanonical(&p)
	if err != nil {
		return nil, err
	}
	// SECURITY: self-check with an explicit (not environment) policy, so this writer behaves the same whether or not
	// NEXUS_REQUIRE_PQ is set in the process; a v1 writer must still be able to emit a v1 pack (NIST SI-7).
	if _, err := ParseWithPolicy(out, 0, time.UnixMilli(h.CreatedAt), Policy{}); err != nil {
		return nil, err
	}
	return out, nil
}

// canonicalHead computes the segment refs and Merkle root for segs and returns the canonical head text (serde's
// exact byte form), shared by the v1/v2 Ed25519 writers and the hybrid writer. Segments are taken in Merkle order
// from Segments; every name in segs must be a known segment (else len(ls) != len(segs)).
func canonicalHead(h Head, segs map[string]string) (string, error) {
	var ls []leaf
	for _, n := range Segments {
		t, ok := segs[n]
		if !ok {
			continue
		}
		d := sha256.Sum256([]byte(t))
		h.Segments = append(h.Segments, SegmentRef{Name: n, Bytes: uint64(len(t)), SHA256: hex.EncodeToString(d[:])})
		ls = append(ls, leaf{n, d})
	}
	if len(ls) != len(segs) {
		return "", ErrBad
	}
	r := MerkleRoot(ls)
	h.MerkleRoot = hex.EncodeToString(r[:])
	out, err := encodeCanonical(&h)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// encodeCanonical marshals v the way the Rust writer does: compact JSON, HTML escaping off, no trailing newline.
func encodeCanonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, ErrBad
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
