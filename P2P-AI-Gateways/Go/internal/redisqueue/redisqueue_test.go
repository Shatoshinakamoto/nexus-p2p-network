package redisqueue

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func testKey() []byte {
	return bytes.Repeat([]byte{0x42}, MinKeyBytes)
}

func TestQueueAdmissionAndKindAllowList(t *testing.T) {
	relayPolicy := DefaultQueuePolicy(ModeRelay)
	if err := CheckQueueAdmission(relayPolicy, KindChat, 0); err != nil {
		t.Fatalf("relay should accept chat: %v", err)
	}
	if err := CheckQueueAdmission(relayPolicy, KindSandboxRun, 0); !errors.Is(err, ErrInvalidKind) {
		t.Fatalf("relay must reject non-chat sandbox_run, got %v", err)
	}

	homeless := DefaultQueuePolicy(ModeRedisOnlyHomeless)
	for _, k := range []JobKind{KindChat, KindEmbed, KindWorkspaceTool, KindSandboxRun, KindWebTool, KindModelOp} {
		if err := CheckQueueAdmission(homeless, k, 10); err != nil {
			t.Errorf("homeless policy rejected valid kind %q: %v", k, err)
		}
	}
	if err := CheckQueueAdmission(homeless, JobKind("shell_eval"), 0); !errors.Is(err, ErrInvalidKind) {
		t.Fatalf("unknown kind must be rejected, got %v", err)
	}
	if err := CheckQueueAdmission(homeless, KindChat, homeless.MaxDepth); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("full queue must return ErrQueueFull, got %v", err)
	}
}

func TestSealAndOpenEnvelopeSecurity(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	policy := DefaultQueuePolicy(ModeRedisOnlyHomeless)
	env := Envelope{
		Version:       EnvelopeVersion,
		Purpose:       "ev",
		JobID:         "job-abc123",
		CommandID:     "cmd-001",
		PeerID:        "peer-alpha",
		DispatcherID:  "replica-1",
		Kind:          KindWorkspaceTool,
		Seq:           0,
		IssuedAtUnix:  now.Unix(),
		ExpiresAtUnix: now.Add(60 * time.Second).Unix(),
		Payload:       `{"ok":true}`,
	}

	key := testKey()
	mac, err := SealEnvelope(key, env, policy)
	if err != nil {
		t.Fatalf("SealEnvelope failed: %v", err)
	}
	if err := OpenEnvelope(key, env, mac, "peer-alpha", "replica-1", policy, now.Add(10*time.Second)); err != nil {
		t.Fatalf("OpenEnvelope valid envelope failed: %v", err)
	}

	// Wrong peer binding fails closed.
	if err := OpenEnvelope(key, env, mac, "peer-beta", "replica-1", policy, now); !errors.Is(err, ErrBadMAC) {
		t.Fatalf("expected ErrBadMAC for peer mismatch, got %v", err)
	}
	// Wrong dispatcher binding fails closed.
	if err := OpenEnvelope(key, env, mac, "peer-alpha", "replica-2", policy, now); !errors.Is(err, ErrBadMAC) {
		t.Fatalf("expected ErrBadMAC for dispatcher mismatch, got %v", err)
	}
	// Tampered payload fails closed.
	tampered := env
	tampered.Payload = `{"ok":false}`
	if err := OpenEnvelope(key, tampered, mac, "peer-alpha", "replica-1", policy, now); !errors.Is(err, ErrBadMAC) {
		t.Fatalf("expected ErrBadMAC for tampered payload, got %v", err)
	}
	// Expired envelope fails closed.
	if err := OpenEnvelope(key, env, mac, "peer-alpha", "replica-1", policy, now.Add(61*time.Second)); !errors.Is(err, ErrEnvelopeExpired) {
		t.Fatalf("expected ErrEnvelopeExpired, got %v", err)
	}
	// Future-dated beyond skew fails closed.
	if err := OpenEnvelope(key, env, mac, "peer-alpha", "replica-1", policy, now.Add(-60*time.Second)); !errors.Is(err, ErrEnvelopeExpired) {
		t.Fatalf("expected ErrEnvelopeExpired for future skew, got %v", err)
	}
	// Short HMAC key fails closed.
	if _, err := SealEnvelope([]byte("short"), env, policy); !errors.Is(err, ErrKeySize) {
		t.Fatalf("expected ErrKeySize, got %v", err)
	}
}

func TestSeqTrackerMonotonicAndDeduplicating(t *testing.T) {
	tr, err := NewSeqTracker(10)
	if err != nil {
		t.Fatalf("NewSeqTracker failed: %v", err)
	}
	// First event must start at 0.
	if _, err := tr.Observe(1); !errors.Is(err, ErrSeqGap) {
		t.Fatalf("expected ErrSeqGap for non-zero start, got %v", err)
	}
	if act, err := tr.Observe(0); err != nil || act != SeqAccept {
		t.Fatalf("expected SeqAccept for 0, got act=%v err=%v", act, err)
	}
	if act, err := tr.Observe(1); err != nil || act != SeqAccept {
		t.Fatalf("expected SeqAccept for 1, got act=%v err=%v", act, err)
	}
	// Failover replay of seq 0 or 1 is ignored cleanly.
	if act, err := tr.Observe(0); err != nil || act != SeqDuplicate {
		t.Fatalf("expected SeqDuplicate for 0, got act=%v err=%v", act, err)
	}
	if act, err := tr.Observe(1); err != nil || act != SeqDuplicate {
		t.Fatalf("expected SeqDuplicate for 1, got act=%v err=%v", act, err)
	}
	// Sequence gap fails closed.
	if _, err := tr.Observe(3); !errors.Is(err, ErrSeqGap) {
		t.Fatalf("expected ErrSeqGap for 3, got %v", err)
	}
	// Overflow beyond cap fails closed.
	if _, err := tr.Observe(11); !errors.Is(err, ErrSeqOverflow) {
		t.Fatalf("expected ErrSeqOverflow for 11, got %v", err)
	}
}
