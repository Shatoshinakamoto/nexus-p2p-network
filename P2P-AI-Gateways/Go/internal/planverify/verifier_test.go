package planverify

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

func mustSignPlan(t *testing.T, priv ed25519.PrivateKey, p Plan) []byte {
	t.Helper()
	return ed25519.Sign(priv, CanonicalBytes(p))
}

func TestVerifyRejectsTamperExpiryPeerReplayAndFullCache(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	v, err := NewVerifier(pub, "peer-a", 1)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	base := Plan{
		PlanID:     "plan-1",
		PeerID:     "peer-a",
		ModelSHA:   "abc123",
		LayerStart: 0,
		LayerEnd:   16,
		IssuedAt:   1000,
		ExpiresAt:  1120,
		Nonce:      [16]byte{1, 2, 3},
	}
	sig := mustSignPlan(t, priv, base)
	if err := v.Verify(base, sig, 1010); err != nil {
		t.Fatalf("valid plan failed: %v", err)
	}
	// Replay must fail closed.
	if err := v.Verify(base, sig, 1015); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay expected ErrReplay, got %v", err)
	}
	// Full cache must fail closed while nonce is still live.
	second := base
	second.Nonce = [16]byte{4, 5, 6}
	if err := v.Verify(second, mustSignPlan(t, priv, second), 1015); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatalf("full cache expected ErrReplayCacheFull, got %v", err)
	}
	// After expiry+skew, old nonce is pruned and second succeeds.
	second.IssuedAt = 1200
	second.ExpiresAt = 1320
	if err := v.Verify(second, mustSignPlan(t, priv, second), 1205); err != nil {
		t.Fatalf("post-expiry plan failed: %v", err)
	}
	// Wrong peer refused.
	wrongPeer := second
	wrongPeer.PeerID = "peer-b"
	wrongPeer.Nonce = [16]byte{7}
	if err := v.Verify(wrongPeer, mustSignPlan(t, priv, wrongPeer), 1205); !errors.Is(err, ErrUnauthorizedPeer) {
		t.Fatalf("wrong peer expected ErrUnauthorizedPeer, got %v", err)
	}
	// Tampered layer range fails signature verification.
	tampered := second
	tampered.LayerEnd = 20
	if err := v.Verify(tampered, mustSignPlan(t, priv, second), 1205); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered plan expected ErrBadSignature, got %v", err)
	}
	// Expired plan refused.
	if err := v.Verify(second, mustSignPlan(t, priv, second), 1400); !errors.Is(err, ErrExpiredOrSkewed) {
		t.Fatalf("expired plan expected ErrExpiredOrSkewed, got %v", err)
	}
}
