package gateway

// File: internal/gateway/mutual_optin_handshake.go
//
// Purpose and place in the project:
//
//	A real cryptographic mutual opt-in handshake for the decentralized <-> centralized
//	discovery boundary (roadmap P06 / E12 "Mutual-OptIn-Handshake"). Before this file the
//	"handshake" was a local AND of four booleans on one MutualDiscoveryPolicy value
//	(decentralized_discovery_failsafe.go): a gateway could set MeshDiscoversCentral =
//	CentralAdvertisesToMesh = true by itself, so one side alone decided a mutual relationship.
//	There was no protocol: the mesh never proved that IT also opted in, and nothing bound an
//	opt-in to a specific signer or a time window.
//
//	This file adds the missing protocol. Each side (the decentralized mesh and the centralized
//	directory) publishes a signed OptInOffer stating what IT is willing to do. A party verifies
//	the OTHER side's signed offer (authenticity, key pin, freshness, anti-replay) and then
//	NegotiateMutualOptIn computes the effective MutualDiscoveryPolicy as the INTERSECTION of the
//	two offers. A capability is enabled only when BOTH signed offers permit it, so neither side
//	can unilaterally turn on a cross-boundary tier. The negotiated policy feeds the existing
//	ResolveFailsafeDiscoveryChain / EscalateDiscovery engine unchanged.
//
// Inputs, outputs and trust boundaries:
//   - Inputs: a local OptInOffer (this node's own opt-in, trusted) and a SignedOptInOffer
//     received from the peer across the network (UNTRUSTED until its signature and shape are
//     verified here). Time is caller-supplied (now_unix) so verification is deterministic and
//     has no hidden TOCTOU.
//   - Output: an effective MutualDiscoveryPolicy (the mutual intersection) or a fixed-text error.
//   - Trust boundary: the peer's offer arrives over the mesh/public network and is attacker-
//     controlled. Trust is established ONLY by an Ed25519 signature over a domain-separated,
//     unambiguous canonical pre-image, optionally pinned to an expected peer key.
//
// Security controls it implements (with references):
//   - CWE-347 (improper verification of signature): the peer offer is accepted only if its
//     Ed25519 signature verifies over the canonical bytes; a merely non-empty signature is
//     rejected. NIST SP 800-53 SC-13 / IA-7, FIPS 186-5.
//   - CWE-290 / CWE-345 (authentication bypass / insufficient authenticity): optional key pin
//     (expectedPeerPubkeyHex) ties an offer to a known peer identity; fail-closed if it differs.
//   - CWE-294 (replay): a per-offer 16-byte nonce plus a bounded replay guard reject a captured
//     offer being presented again; a short validity window bounds the attack surface.
//   - CWE-324 / CWE-613 (expired key/credential use): offers carry issued_at / expires_at and are
//     rejected outside the window (with a small symmetric clock skew). NIST SC-12.
//   - CWE-20 (improper input validation): every field is bounded and charset-checked before use
//     (side enum, 32-lowercase-hex nonce, 64-lowercase-hex key, sane timestamps).
//   - CWE-400 / CWE-770 (resource exhaustion): the replay guard is capacity-bounded and refuses
//     new entries when full rather than growing without limit.
//   - CWE-209 / CWE-532 / CWE-200 (information leak via errors/logs): all errors are fixed text
//     that never echo attacker input, keys or signatures.
//   - "Deny by default": NegotiateMutualOptIn returns the zero MutualDiscoveryPolicy (nothing
//     allowed) on ANY verification failure. NIST AC-3, CISA Secure-by-Design.
//
// Dependencies and why they were chosen:
//   - crypto/ed25519, crypto/rand, crypto/subtle, encoding/hex: Go standard library, FIPS 186-5
//     Ed25519; no third-party crypto (vetted-library rule). Same primitive and domain-separation
//     style already used by dual_ledger.go in this package, so keys and canonical formats are
//     consistent across the gateway.
//   - No new module dependency is introduced.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync"
)

// optInHandshakePrefix domain-separates mutual opt-in signatures from every other Ed25519
// signature the same mesh/directory keys produce (dual receipts, discovery adverts, grants), so
// one can never be replayed as another. Versioned by the prefix (CWE-347 defence in depth).
const optInHandshakePrefix = "NEXUS-MESH-OPTIN-HANDSHAKE-v1\x00"

// Handshake bounds. All are small fixed limits (CWE-400/770, CWE-20).
const (
	// optInNonceBytes is the anti-replay nonce size (128 bits of CSPRNG entropy, CWE-330/294).
	optInNonceBytes = 16
	// optInNonceHexLen is the expected hex length of a nonce (2 chars per byte).
	optInNonceHexLen = optInNonceBytes * 2
	// optInMaxClockSkewSecs tolerates modest clock drift between peers without widening the
	// replay window meaningfully (CWE-324/613).
	optInMaxClockSkewSecs int64 = 120
	// optInMaxValiditySecs caps how long a single offer may be valid, so a leaked offer cannot be
	// replayed indefinitely even if the issuer set a far-future expiry (defence in depth).
	optInMaxValiditySecs int64 = 3600
	// optInReplayGuardMax bounds the replay-guard memory (CWE-400); when full, new nonces are
	// refused (fail-closed) rather than evicting a live nonce.
	optInReplayGuardMax = 65536
)

// OptInSide names the two ends of the decentralized <-> centralized boundary. An offer and the
// peer offer it is negotiated against MUST be opposite sides, so a node can never "negotiate"
// with itself or with another node of the same role.
type OptInSide string

const (
	// SideDecentralized is the mesh / decentralized-first side.
	SideDecentralized OptInSide = "decentralized"
	// SideCentralized is the central directory / failover side.
	SideCentralized OptInSide = "centralized"
)

// OptInOffer is one side's signed statement of what it is willing to do across the boundary.
// The four willingness booleans mirror MutualDiscoveryPolicy so the negotiated result maps onto
// the existing failsafe engine with no translation.
type OptInOffer struct {
	Side OptInSide `json:"side"`
	// AllowDecentralizedDiscovery: this side consents to decentralized (DHT/LAN/STUN) discovery.
	AllowDecentralizedDiscovery bool `json:"allow_decentralized_discovery"`
	// AllowCentralizedDiscovery: this side consents to centralized directory discovery/fallback.
	AllowCentralizedDiscovery bool `json:"allow_centralized_discovery"`
	// CentralAdvertisesToMesh: the central directory consents to being advertised INTO the mesh.
	CentralAdvertisesToMesh bool `json:"central_advertises_to_mesh"`
	// MeshDiscoversCentral: the mesh consents to discovering the central directory.
	MeshDiscoversCentral bool `json:"mesh_discovers_central"`
	// NonceHex is a fresh 16-byte CSPRNG nonce (32 lowercase hex), unique per offer (CWE-294).
	NonceHex string `json:"nonce_hex"`
	// IssuedAtUnix / ExpiresAtUnix bound validity (seconds since epoch, CWE-324/613).
	IssuedAtUnix  int64 `json:"issued_at_unix"`
	ExpiresAtUnix int64 `json:"expires_at_unix"`
	// PubkeyHex is the issuer's Ed25519 public key (64 lowercase hex) that signs this offer.
	PubkeyHex string `json:"pubkey_hex"`
}

// SignedOptInOffer is an OptInOffer plus the issuer's Ed25519 signature over its canonical bytes.
type SignedOptInOffer struct {
	Offer  OptInOffer `json:"offer"`
	SigHex string     `json:"sig_hex"`
}

// Fixed refusal texts. They never echo attacker input (CWE-209/532/200).
var (
	errOptInBadSide     = errors.New("offer side must be \"decentralized\" or \"centralized\"")
	errOptInBadNonce    = errors.New("offer nonce must be 32 lowercase hex characters (16 bytes)")
	errOptInBadTimes    = errors.New("offer must have 0 < issued_at < expires_at within the max validity window")
	errOptInBadKey      = errors.New("offer pubkey_hex must be a 32-byte Ed25519 key in lowercase hex")
	errOptInExpired     = errors.New("offer is not valid at the given time (expired, not yet valid, or clock skew)")
	errOptInBadSig      = errors.New("offer signature is missing, malformed, or does not verify")
	errOptInKeyPin      = errors.New("offer pubkey does not match the pinned peer key")
	errOptInSameSide    = errors.New("local and peer offers must be opposite sides")
	errOptInReplayed    = errors.New("offer nonce has already been seen (replay)")
	errOptInGuardFull   = errors.New("replay guard is full")
	errOptInSignerState = errors.New("signing key is invalid")
)

// boolField encodes a bool as a single unambiguous canonical byte ("1"/"0").
func boolField(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// optInCanonical is the exact byte string the issuer signs: the domain prefix, then every field
// except the signature, one per line, in this fixed order. Every field is a constrained charset
// that cannot contain a newline (enum, "0"/"1", decimal, lowercase hex), so the join is
// unambiguous and no field boundary can be forged (CWE-347 canonicalization).
func optInCanonical(o OptInOffer) []byte {
	parts := []string{
		string(o.Side),
		boolField(o.AllowDecentralizedDiscovery),
		boolField(o.AllowCentralizedDiscovery),
		boolField(o.CentralAdvertisesToMesh),
		boolField(o.MeshDiscoversCentral),
		strings.ToLower(o.NonceHex),
		strconv.FormatInt(o.IssuedAtUnix, 10),
		strconv.FormatInt(o.ExpiresAtUnix, 10),
		strings.ToLower(o.PubkeyHex),
	}
	return []byte(optInHandshakePrefix + strings.Join(parts, "\n"))
}

// isLowerHex reports whether s is exactly n lowercase-hex characters. Used instead of a regular
// expression so there is no regex engine and no ReDoS surface (CWE-1333); it is a single linear
// scan with no backtracking.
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

// validOptInShape checks every field of an offer against its bound and charset (CWE-20) BEFORE
// any cryptographic work, so malformed input is cheap to reject.
func validOptInShape(o OptInOffer) error {
	if o.Side != SideDecentralized && o.Side != SideCentralized {
		return errOptInBadSide
	}
	if !isLowerHex(o.NonceHex, optInNonceHexLen) {
		return errOptInBadNonce
	}
	// SECURITY: bound the validity window and reject non-positive / inverted timestamps
	// (CWE-20, CWE-324/613). A far-future expiry is clamped by the max-validity rule.
	if o.IssuedAtUnix <= 0 || o.ExpiresAtUnix <= o.IssuedAtUnix ||
		o.ExpiresAtUnix-o.IssuedAtUnix > optInMaxValiditySecs {
		return errOptInBadTimes
	}
	if !isLowerHex(o.PubkeyHex, ed25519.PublicKeySize*2) {
		return errOptInBadKey
	}
	return nil
}

// GenerateOptInNonce returns a fresh 16-byte CSPRNG nonce as lowercase hex (CWE-330). Callers use
// it when building an offer; a nonce must never be reused (CWE-294).
func GenerateOptInNonce() (string, error) {
	b := make([]byte, optInNonceBytes)
	if _, err := rand.Read(b); err != nil {
		// SECURITY: fail closed if the CSPRNG is unavailable rather than returning a weak nonce.
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// SignOptInOffer fills the offer's PubkeyHex from the signing key and returns the signed offer.
//
// Parameters:
//   - priv: a valid 32-byte-seed Ed25519 private key (ed25519.PrivateKey). Precondition: the
//     caller owns this key; it is never logged or returned.
//   - o: the offer to sign; its Side, Nonce and timestamps must already be set and well-formed.
//
// Returns the SignedOptInOffer, or errOptInSignerState / a shape error. The offer's PubkeyHex is
// overwritten with the key that actually signs, so a caller cannot sign under someone else's id.
//
// Security: produces the authenticity proof later checked by VerifySignedOptInOffer (CWE-347).
func SignOptInOffer(priv ed25519.PrivateKey, o OptInOffer) (SignedOptInOffer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedOptInOffer{}, errOptInSignerState
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return SignedOptInOffer{}, errOptInSignerState
	}
	// Bind the offer to the real signing key (lowercase hex), regardless of any value supplied.
	o.PubkeyHex = hex.EncodeToString(pub)
	if err := validOptInShape(o); err != nil {
		return SignedOptInOffer{}, err
	}
	sig := ed25519.Sign(priv, optInCanonical(o))
	return SignedOptInOffer{Offer: o, SigHex: hex.EncodeToString(sig)}, nil
}

// VerifySignedOptInOffer verifies an UNTRUSTED peer offer: shape, optional key pin, freshness
// against now, and the Ed25519 signature. It returns nil only when the offer is authentic and
// currently valid; otherwise a fixed-text error (fail-closed).
//
// Parameters:
//   - s: the signed offer received from the peer (attacker-controlled).
//   - nowUnix: the caller's current time (seconds). Caller-supplied for deterministic checks.
//   - expectedPeerPubkeyHex: optional pin. If non-empty, the offer's key MUST equal it; if empty,
//     any well-formed key is accepted (trust-on-first-use is the caller's separate concern).
//
// Security: the single point where a peer's opt-in becomes trusted (CWE-347/290/294/324).
func VerifySignedOptInOffer(s SignedOptInOffer, nowUnix int64, expectedPeerPubkeyHex string) error {
	if err := validOptInShape(s.Offer); err != nil {
		return err
	}
	// SECURITY: optional identity pin (CWE-290/345). Compare decoded key bytes in constant time.
	if expectedPeerPubkeyHex != "" {
		if !isLowerHex(strings.ToLower(expectedPeerPubkeyHex), ed25519.PublicKeySize*2) {
			return errOptInKeyPin
		}
		want, err1 := hex.DecodeString(strings.ToLower(expectedPeerPubkeyHex))
		got, err2 := hex.DecodeString(s.Offer.PubkeyHex)
		if err1 != nil || err2 != nil || subtle.ConstantTimeCompare(want, got) != 1 {
			return errOptInKeyPin
		}
	}
	// SECURITY: freshness window with symmetric skew (CWE-324/613/294). The offer must be at or
	// after issued_at (minus skew) and at or before expires_at (plus skew).
	if nowUnix < s.Offer.IssuedAtUnix-optInMaxClockSkewSecs ||
		nowUnix > s.Offer.ExpiresAtUnix+optInMaxClockSkewSecs {
		return errOptInExpired
	}
	// SECURITY: verify the Ed25519 signature over the canonical bytes (CWE-347). A malformed or
	// non-verifying signature is rejected; a merely non-empty one is never accepted.
	pub, errK := hex.DecodeString(s.Offer.PubkeyHex)
	sig, errS := hex.DecodeString(s.SigHex)
	if errK != nil || errS != nil || len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return errOptInBadSig
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), optInCanonical(s.Offer), sig) {
		return errOptInBadSig
	}
	return nil
}

// negotiatePolicy maps two opposite-side offers onto the effective MutualDiscoveryPolicy. A field
// is true only when BOTH offers set it (intersection), so neither side can unilaterally enable a
// cross-boundary capability. This is the whole point of a MUTUAL handshake.
func negotiatePolicy(a, b OptInOffer) MutualDiscoveryPolicy {
	return MutualDiscoveryPolicy{
		AllowDecentralizedDiscovery: a.AllowDecentralizedDiscovery && b.AllowDecentralizedDiscovery,
		AllowCentralizedDiscovery:   a.AllowCentralizedDiscovery && b.AllowCentralizedDiscovery,
		CentralAdvertisesToMesh:     a.CentralAdvertisesToMesh && b.CentralAdvertisesToMesh,
		MeshDiscoversCentral:        a.MeshDiscoversCentral && b.MeshDiscoversCentral,
	}
}

// NegotiateMutualOptIn verifies the peer's signed offer and returns the effective
// MutualDiscoveryPolicy as the intersection of the local and peer offers.
//
// Parameters:
//   - local: THIS node's own offer (trusted; still shape-checked). Its Side must be the opposite
//     of the peer's.
//   - peer: the peer's signed offer (untrusted until verified here).
//   - nowUnix: the caller's current time (seconds).
//   - expectedPeerPubkeyHex: optional peer key pin (see VerifySignedOptInOffer).
//
// Returns the negotiated policy and nil on success, or the ZERO policy (nothing allowed) and a
// fixed-text error on any failure (deny by default, NIST AC-3).
//
// Preconditions: callers that need anti-replay across offers should also call
// (*OptInReplayGuard).Remember with the peer nonce; this function alone is stateless and
// deterministic so it is easy to test and reason about.
func NegotiateMutualOptIn(local OptInOffer, peer SignedOptInOffer, nowUnix int64, expectedPeerPubkeyHex string) (MutualDiscoveryPolicy, error) {
	zero := MutualDiscoveryPolicy{}
	// SECURITY: the local offer is THIS node's own opt-in, so it is trusted and NOT signature-
	// verified; only its Side is validated (its willingness booleans need no crypto). The peer
	// offer is untrusted and gets the full authenticity + freshness + key-pin check (CWE-347).
	if local.Side != SideDecentralized && local.Side != SideCentralized {
		return zero, errOptInBadSide
	}
	if err := VerifySignedOptInOffer(peer, nowUnix, expectedPeerPubkeyHex); err != nil {
		return zero, err
	}
	// SECURITY: a handshake is between OPPOSITE sides; refuse same-side so a node cannot negotiate
	// with itself or another peer of its own role to self-grant a cross-boundary tier (CWE-290).
	if local.Side == peer.Offer.Side {
		return zero, errOptInSameSide
	}
	return negotiatePolicy(local, peer.Offer), nil
}

// OptInReplayGuard is a bounded, concurrency-safe set of peer nonces already accepted, so a
// captured offer cannot be replayed within its validity window (CWE-294). It is optional and kept
// separate from NegotiateMutualOptIn so that function stays pure and deterministic.
type OptInReplayGuard struct {
	mu   sync.Mutex
	seen map[string]struct{}
	max  int
}

// NewOptInReplayGuard returns a guard bounded to a sane maximum (CWE-400/770).
func NewOptInReplayGuard() *OptInReplayGuard {
	return &OptInReplayGuard{seen: make(map[string]struct{}), max: optInReplayGuardMax}
}

// Remember records a peer nonce the first time it is seen. It returns errOptInReplayed if the
// nonce was already recorded (replay), errOptInBadNonce if malformed, or errOptInGuardFull if the
// guard is at capacity (fail-closed: a full guard refuses rather than forgetting a live nonce).
//
// Security: the anti-replay step of the handshake; call it AFTER NegotiateMutualOptIn succeeds so
// only authentic offers consume capacity (CWE-294, CWE-400).
func (g *OptInReplayGuard) Remember(nonceHex string) error {
	if !isLowerHex(nonceHex, optInNonceHexLen) {
		return errOptInBadNonce
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.seen[nonceHex]; ok {
		return errOptInReplayed
	}
	if len(g.seen) >= g.max {
		return errOptInGuardFull
	}
	g.seen[nonceHex] = struct{}{}
	return nil
}
