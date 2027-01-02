package protohello

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func TestNegotiateVersionRange(t *testing.T) {
	allowed := map[string]struct{}{
		"stream":    {},
		"tool-safe": {},
	}
	neg, err := NegotiateVersionRange(
		VersionRange{Min: 1, Max: 4, Features: []string{"stream", "tool-safe", "unknown"}},
		VersionRange{Min: 2, Max: 3, Features: []string{"TOOL-SAFE", "evil"}},
		2,
		allowed,
	)
	if err != nil {
		t.Fatalf("NegotiateVersionRange failed: %v", err)
	}
	if neg.Version != 3 || len(neg.Features) != 1 || neg.Features[0] != "tool-safe" {
		t.Fatalf("unexpected negotiation result: %+v", neg)
	}

	// Anti-downgrade floor enforced.
	if _, err := NegotiateVersionRange(
		VersionRange{Min: 1, Max: 3},
		VersionRange{Min: 1, Max: 2},
		3,
		allowed,
	); !errors.Is(err, ErrIncompatibleVersion) {
		t.Fatalf("expected ErrIncompatibleVersion for downgrade, got %v", err)
	}

	// Oversized feature list rejected.
	many := make([]string, MaxFeatures+1)
	if _, err := NegotiateVersionRange(
		VersionRange{Min: 1, Max: 2, Features: many},
		VersionRange{Min: 1, Max: 2},
		1,
		allowed,
	); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("expected ErrInvalidRange for too many features, got %v", err)
	}
}

func TestHandshakeReplayAndExpiry(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	id, err := DerivePeerID(pub)
	if err != nil {
		t.Fatalf("DerivePeerID failed: %v", err)
	}

	v, err := NewHandshakeValidator(
		VersionRange{Min: 2, Max: 4, Features: []string{"stream"}},
		2,
		map[string]struct{}{"stream": {}},
		30*time.Second,
		30*time.Second,
	)
	if err != nil {
		t.Fatalf("NewHandshakeValidator failed: %v", err)
	}

	now := time.Unix(1_760_000_000, 0).UTC()
	hello := HelloMessage{
		Identity:   PeerIdentity{PeerID: id, PublicKey: pub},
		Range:      VersionRange{Min: 1, Max: 3, Features: []string{"stream"}},
		SentAtUnix: now.Unix(),
	}
	ch, neg, err := v.AcceptHello(hello, now)
	if err != nil {
		t.Fatalf("AcceptHello failed: %v", err)
	}
	if neg.Version != 3 || ch.Version != 3 {
		t.Fatalf("unexpected negotiated version: neg=%+v ch=%+v", neg, ch)
	}
	resp, err := SignChallengeResponse(priv, ch)
	if err != nil {
		t.Fatalf("SignChallengeResponse failed: %v", err)
	}
	if err := v.VerifyResponse(resp, now.Add(5*time.Second)); err != nil {
		t.Fatalf("VerifyResponse failed: %v", err)
	}
	// Replay of consumed nonce must fail closed with ErrReplayedNonce.
	if err := v.VerifyResponse(resp, now.Add(6*time.Second)); !errors.Is(err, ErrReplayedNonce) {
		t.Fatalf("expected ErrReplayedNonce, got %v", err)
	}

	// Expired challenge must be rejected.
	ch2, _, err := v.AcceptHello(hello, now)
	if err != nil {
		t.Fatalf("second AcceptHello failed: %v", err)
	}
	resp2, err := SignChallengeResponse(priv, ch2)
	if err != nil {
		t.Fatalf("second SignChallengeResponse failed: %v", err)
	}
	if err := v.VerifyResponse(resp2, now.Add(45*time.Second)); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("expected pruned/expired challenge rejection, got %v", err)
	}

	// Bad signature rejected.
	ch3, _, err := v.AcceptHello(hello, now)
	if err != nil {
		t.Fatalf("third AcceptHello failed: %v", err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(other) failed: %v", err)
	}
	forged, err := SignChallengeResponse(otherPriv, ch3)
	if err != nil {
		t.Fatalf("SignChallengeResponse(other) failed: %v", err)
	}
	forged.Identity = PeerIdentity{PeerID: id, PublicKey: pub}
	if err := v.VerifyResponse(forged, now.Add(2*time.Second)); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("expected ErrBadSignature for forged signature, got %v", err)
	}
}

func TestStreamEventAndResourcePolicySchemas(t *testing.T) {
	ev, err := DecodeTokenStreamEvent([]byte(`{"session_id":"sess-1","seq":1,"kind":"token","text":"hello"}`), false, 0)
	if err != nil {
		t.Fatalf("DecodeTokenStreamEvent failed: %v", err)
	}
	if ev.Kind != EventToken || ev.Text != "hello" {
		t.Fatalf("unexpected event: %+v", ev)
	}
	// Non-monotonic sequence rejected.
	if err := ValidateTokenStreamEvent(ev, true, 1); !errors.Is(err, ErrOutOfOrderSeq) {
		t.Fatalf("expected ErrOutOfOrderSeq, got %v", err)
	}
	// Unknown JSON field rejected.
	if _, err := DecodeTokenStreamEvent([]byte(`{"session_id":"sess-1","seq":2,"kind":"heartbeat","extra":1}`), true, 1); !errors.Is(err, ErrInvalidStreamEvent) {
		t.Fatalf("expected ErrInvalidStreamEvent for unknown field, got %v", err)
	}
	// Trailing JSON rejected.
	if _, err := DecodeTokenStreamEvent([]byte(`{"session_id":"sess-1","seq":2,"kind":"heartbeat"}{}`), true, 1); !errors.Is(err, ErrInvalidStreamEvent) {
		t.Fatalf("expected ErrInvalidStreamEvent for trailing token, got %v", err)
	}
	// Invalid UTF-8 rejected.
	if err := ValidateTokenStreamEvent(TokenStreamEvent{SessionID: "sess-1", Seq: 2, Kind: EventToken, Text: string([]byte{0xff, 0xfe})}, true, 1); !errors.Is(err, ErrInvalidStreamEvent) {
		t.Fatalf("expected ErrInvalidStreamEvent for bad UTF-8, got %v", err)
	}

	pol, err := DecodeResourcePolicy([]byte(`{"max_vram_mb":8192,"max_ram_mb":16384,"max_cpu_percent":80,"max_concurrency":4,"max_wall_seconds":120,"allow_network":false}`))
	if err != nil {
		t.Fatalf("DecodeResourcePolicy failed: %v", err)
	}
	if pol.AllowNetwork || pol.MaxCPUPercent != 80 {
		t.Fatalf("unexpected policy: %+v", pol)
	}
	if _, err := DecodeResourcePolicy([]byte(`{"max_vram_mb":0,"max_ram_mb":16384,"max_cpu_percent":80,"max_concurrency":4,"max_wall_seconds":120,"allow_network":false}`)); !errors.Is(err, ErrInvalidResourcePolicy) {
		t.Fatalf("expected ErrInvalidResourcePolicy for zero VRAM, got %v", err)
	}
	if _, err := DecodeResourcePolicy([]byte(`{"max_vram_mb":1024,"max_ram_mb":1024,"max_cpu_percent":101,"max_concurrency":1,"max_wall_seconds":60,"allow_network":false}`)); !errors.Is(err, ErrInvalidResourcePolicy) {
		t.Fatalf("expected ErrInvalidResourcePolicy for CPU>100, got %v", err)
	}
}
