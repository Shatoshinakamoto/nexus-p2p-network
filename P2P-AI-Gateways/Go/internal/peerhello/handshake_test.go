package peerhello

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func TestHandshakeRoundTripAndReplayProtection(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	ver := NewVerifier(1, 3)

	ch, err := ver.Issue(now)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := SignResponse(priv, 2, ch)
	if err != nil {
		t.Fatal(err)
	}
	if err := ver.Verify(resp, now.Add(5*time.Second)); err != nil {
		t.Fatalf("valid handshake rejected: %v", err)
	}
	// Replay must fail because nonce is single-use (CWE-294).
	if err := ver.Verify(resp, now.Add(6*time.Second)); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("replayed handshake must fail, got %v", err)
	}
}

func TestHandshakeRejectsTamperedIdentityOrSignature(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	ver := NewVerifier(1, 2)

	ch, err := ver.Issue(now)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := SignResponse(priv, 2, ch)
	if err != nil {
		t.Fatal(err)
	}
	resp.Identity.PeerID = "peer-000000000000000000000000"
	if err := ver.Verify(resp, now); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("spoofed peer id must fail, got %v", err)
	}

	ch2, err := ver.Issue(now)
	if err != nil {
		t.Fatal(err)
	}
	resp2, err := SignResponse(priv, 2, ch2)
	if err != nil {
		t.Fatal(err)
	}
	if resp2.SignatureHex[:2] == "00" {
		resp2.SignatureHex = "ff" + resp2.SignatureHex[2:]
	} else {
		resp2.SignatureHex = "00" + resp2.SignatureHex[2:]
	}
	if err := ver.Verify(resp2, now); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered signature must fail, got %v", err)
	}
}
