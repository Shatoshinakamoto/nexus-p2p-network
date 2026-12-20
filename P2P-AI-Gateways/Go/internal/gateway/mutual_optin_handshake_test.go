package gateway

// File: internal/gateway/mutual_optin_handshake_test.go
//
// Behavioural tests for the mutual opt-in handshake (roadmap P06/E12). They prove the properties
// the audit found missing from the old boolean-AND stub: a peer offer is trusted ONLY via a
// verified Ed25519 signature, the negotiated policy is the mutual intersection (neither side can
// unilaterally enable a cross-boundary tier), and tampered / expired / replayed / wrong-key /
// same-side offers are all refused fail-closed. Security tests use malicious inputs per the
// project's test-what-attackers-send rule.

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

// newKey returns a fresh Ed25519 keypair for a test.
func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

// mkOffer builds a well-formed offer for a side at a fixed time window with a fresh nonce.
func mkOffer(t *testing.T, side OptInSide, allowDec, allowCen, centAdv, meshDisc bool) OptInOffer {
	t.Helper()
	nonce, err := GenerateOptInNonce()
	if err != nil {
		t.Fatalf("GenerateOptInNonce: %v", err)
	}
	return OptInOffer{
		Side:                        side,
		AllowDecentralizedDiscovery: allowDec,
		AllowCentralizedDiscovery:   allowCen,
		CentralAdvertisesToMesh:     centAdv,
		MeshDiscoversCentral:        meshDisc,
		NonceHex:                    nonce,
		IssuedAtUnix:                1_000_000,
		ExpiresAtUnix:               1_000_300,
	}
}

func TestSignAndVerifyRoundTrip(t *testing.T) {
	pub, priv := newKey(t)
	signed, err := SignOptInOffer(priv, mkOffer(t, SideCentralized, true, true, true, true))
	if err != nil {
		t.Fatalf("SignOptInOffer: %v", err)
	}
	if signed.Offer.PubkeyHex != hexOf(pub) {
		t.Fatalf("offer key not bound to signer")
	}
	if err := VerifySignedOptInOffer(signed, 1_000_100, ""); err != nil {
		t.Fatalf("verify valid offer: %v", err)
	}
	// With a correct key pin it must still verify.
	if err := VerifySignedOptInOffer(signed, 1_000_100, hexOf(pub)); err != nil {
		t.Fatalf("verify with correct pin: %v", err)
	}
}

func hexOf(b []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = hexdigits[c>>4]
		out[i*2+1] = hexdigits[c&0x0f]
	}
	return string(out)
}

func TestVerifyRejectsTamperedPayload(t *testing.T) {
	_, priv := newKey(t)
	signed, _ := SignOptInOffer(priv, mkOffer(t, SideCentralized, false, true, false, true))
	// Flip a willingness bit after signing: the signature must no longer verify (CWE-347).
	signed.Offer.CentralAdvertisesToMesh = true
	if err := VerifySignedOptInOffer(signed, 1_000_100, ""); err == nil {
		t.Fatalf("tampered offer verified; expected rejection")
	}
}

func TestVerifyRejectsTamperedSignature(t *testing.T) {
	_, priv := newKey(t)
	signed, _ := SignOptInOffer(priv, mkOffer(t, SideCentralized, true, true, true, true))
	// Corrupt one signature byte.
	b := []byte(signed.SigHex)
	if b[0] == 'a' {
		b[0] = 'b'
	} else {
		b[0] = 'a'
	}
	signed.SigHex = string(b)
	if err := VerifySignedOptInOffer(signed, 1_000_100, ""); err == nil {
		t.Fatalf("corrupted signature verified; expected rejection")
	}
}

func TestVerifyRejectsWrongKeyPin(t *testing.T) {
	_, priv := newKey(t)
	otherPub, _ := newKey(t)
	signed, _ := SignOptInOffer(priv, mkOffer(t, SideCentralized, true, true, true, true))
	if err := VerifySignedOptInOffer(signed, 1_000_100, hexOf(otherPub)); err == nil {
		t.Fatalf("offer accepted under wrong pinned key; expected rejection")
	}
}

func TestVerifyRejectsExpiredAndNotYetValid(t *testing.T) {
	_, priv := newKey(t)
	signed, _ := SignOptInOffer(priv, mkOffer(t, SideCentralized, true, true, true, true))
	// Well after expiry + skew.
	if err := VerifySignedOptInOffer(signed, 1_000_300+optInMaxClockSkewSecs+1, ""); err == nil {
		t.Fatalf("expired offer verified; expected rejection")
	}
	// Well before issue - skew.
	if err := VerifySignedOptInOffer(signed, 1_000_000-optInMaxClockSkewSecs-1, ""); err == nil {
		t.Fatalf("not-yet-valid offer verified; expected rejection")
	}
	// Within skew at each edge: valid.
	if err := VerifySignedOptInOffer(signed, 1_000_000-optInMaxClockSkewSecs, ""); err != nil {
		t.Fatalf("offer at issued-skew edge rejected: %v", err)
	}
}

func TestVerifyRejectsMalformedShape(t *testing.T) {
	_, priv := newKey(t)
	// Over-long validity window is refused (CWE-324 defence in depth).
	bad := mkOffer(t, SideCentralized, true, true, true, true)
	bad.ExpiresAtUnix = bad.IssuedAtUnix + optInMaxValiditySecs + 1
	if _, err := SignOptInOffer(priv, bad); err == nil {
		t.Fatalf("over-long validity signed; expected shape rejection")
	}
	// A bad side is refused.
	bad2 := mkOffer(t, OptInSide("router"), true, true, true, true)
	if _, err := SignOptInOffer(priv, bad2); err == nil {
		t.Fatalf("bad side signed; expected shape rejection")
	}
}

func TestNegotiateIsMutualIntersection(t *testing.T) {
	_, meshPriv := newKey(t)
	_, cenPriv := newKey(t)

	// Mesh opts in to everything; central opts in to everything: all four true.
	mesh := mkOffer(t, SideDecentralized, true, true, true, true)
	cenSigned, _ := SignOptInOffer(cenPriv, mkOffer(t, SideCentralized, true, true, true, true))
	pol, err := NegotiateMutualOptIn(mesh, cenSigned, 1_000_100, "")
	if err != nil {
		t.Fatalf("negotiate all-true: %v", err)
	}
	if !(pol.AllowDecentralizedDiscovery && pol.AllowCentralizedDiscovery &&
		pol.CentralAdvertisesToMesh && pol.MeshDiscoversCentral) {
		t.Fatalf("all-true negotiation did not enable all tiers: %+v", pol)
	}

	// Central does NOT advertise to mesh: that one capability must be off even though mesh wanted it.
	cenNoAdv := mkOffer(t, SideCentralized, true, true, false, true)
	cenNoAdvSigned, _ := SignOptInOffer(cenPriv, cenNoAdv)
	pol2, err := NegotiateMutualOptIn(mesh, cenNoAdvSigned, 1_000_100, "")
	if err != nil {
		t.Fatalf("negotiate partial: %v", err)
	}
	if pol2.CentralAdvertisesToMesh {
		t.Fatalf("CentralAdvertisesToMesh enabled though central did not opt in (not mutual)")
	}
	if !pol2.MeshDiscoversCentral {
		t.Fatalf("MeshDiscoversCentral should stay on (both opted in)")
	}
	_ = meshPriv
}

func TestNegotiateFailsClosedOnBadPeer(t *testing.T) {
	_, cenPriv := newKey(t)
	mesh := mkOffer(t, SideDecentralized, true, true, true, true)
	signed, _ := SignOptInOffer(cenPriv, mkOffer(t, SideCentralized, true, true, true, true))
	// Tamper after signing.
	signed.Offer.AllowDecentralizedDiscovery = !signed.Offer.AllowDecentralizedDiscovery
	pol, err := NegotiateMutualOptIn(mesh, signed, 1_000_100, "")
	if err == nil {
		t.Fatalf("negotiation accepted tampered peer offer")
	}
	if pol != (MutualDiscoveryPolicy{}) {
		t.Fatalf("failed negotiation did not return the zero policy: %+v", pol)
	}
}

func TestNegotiateRejectsSameSide(t *testing.T) {
	_, priv := newKey(t)
	local := mkOffer(t, SideDecentralized, true, true, true, true)
	peerSameSide, _ := SignOptInOffer(priv, mkOffer(t, SideDecentralized, true, true, true, true))
	if _, err := NegotiateMutualOptIn(local, peerSameSide, 1_000_100, ""); err == nil {
		t.Fatalf("same-side negotiation accepted; expected rejection")
	}
}

func TestNegotiatedPolicyFeedsFailsafeChain(t *testing.T) {
	// End-to-end: a negotiated policy drives ResolveFailsafeDiscoveryChain so the whole mesh tier
	// is reachable but the cross-boundary tier is gated on mutual consent.
	_, cenPriv := newKey(t)
	mesh := mkOffer(t, SideDecentralized, true, true, true, true)
	cenNoAdv, _ := SignOptInOffer(cenPriv, mkOffer(t, SideCentralized, true, true, false, true))
	pol, err := NegotiateMutualOptIn(mesh, cenNoAdv, 1_000_100, "")
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	avail := map[DiscoveryTier]bool{
		TierDecentralizedDHT:      true,
		TierLanMdns:               true,
		TierPublicStun:            true,
		TierMeshDiscoveredCentral: true,
		TierStaticCentralFallback: true,
	}
	chain := ResolveFailsafeDiscoveryChain(pol, avail)
	for _, tr := range chain {
		if tr == TierMeshDiscoveredCentral {
			t.Fatalf("mesh-discovered-central tier permitted without mutual advertise consent")
		}
	}
	// The decentralized tiers and the static central fallback are still present.
	if len(chain) == 0 {
		t.Fatalf("expected a non-empty chain for the mutually agreed tiers")
	}
}

func TestReplayGuard(t *testing.T) {
	g := NewOptInReplayGuard()
	nonce, _ := GenerateOptInNonce()
	if err := g.Remember(nonce); err != nil {
		t.Fatalf("first Remember: %v", err)
	}
	if err := g.Remember(nonce); err == nil {
		t.Fatalf("replayed nonce accepted; expected rejection")
	}
	if err := g.Remember("not-hex"); err == nil {
		t.Fatalf("malformed nonce accepted")
	}
}

func TestReplayGuardBoundedFailsClosed(t *testing.T) {
	g := &OptInReplayGuard{seen: make(map[string]struct{}), max: 2}
	n1, _ := GenerateOptInNonce()
	n2, _ := GenerateOptInNonce()
	n3, _ := GenerateOptInNonce()
	if err := g.Remember(n1); err != nil {
		t.Fatalf("n1: %v", err)
	}
	if err := g.Remember(n2); err != nil {
		t.Fatalf("n2: %v", err)
	}
	// At capacity: a new nonce is refused rather than evicting a live one (CWE-400 fail-closed).
	if err := g.Remember(n3); err == nil {
		t.Fatalf("over-capacity nonce accepted; expected guard-full rejection")
	}
}
