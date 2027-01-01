package cppctl

import (
	"errors"
	"strings"
	"testing"
)

const testPeer = "peer-0123456789abcdef01234567"

func TestEnvelopeRoundTripAndReplayGuard(t *testing.T) {
	e := Envelope{
		Kind:      KindPlanAssign,
		PeerID:    testPeer,
		Seq:       1,
		PlanID:    "plan-abc-001",
		Detail:    "assign layers 0..15",
		CreatedMS: 1700000000000,
	}
	frame, err := Encode(e)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	got, err := Decode(frame)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got != e {
		t.Fatalf("mismatch: got %+v want %+v", got, e)
	}

	tracker := NewSeqTracker(4)
	if err := tracker.Accept(got); err != nil {
		t.Fatalf("accept seq 1: %v", err)
	}
	if err := tracker.Accept(got); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected replay error, got %v", err)
	}
	got.Seq = 2
	if err := tracker.Accept(got); err != nil {
		t.Fatalf("accept seq 2: %v", err)
	}
}

func TestEnvelopeRejectsBadInputs(t *testing.T) {
	bad := []Envelope{
		{Kind: "exec", PeerID: testPeer, Seq: 1, CreatedMS: 1},
		{Kind: KindHeartbeat, PeerID: "bad-peer", Seq: 1, CreatedMS: 1},
		{Kind: KindPlanAssign, PeerID: testPeer, Seq: 1, CreatedMS: 1},
		{Kind: KindCancel, PeerID: testPeer, Seq: 0, PlanID: "p1", CreatedMS: 1},
		{Kind: KindError, PeerID: testPeer, Seq: 1, Detail: "line1\nforged", CreatedMS: 1},
		{Kind: KindError, PeerID: testPeer, Seq: 1, Detail: strings.Repeat("x", 600), CreatedMS: 1},
	}
	for i, e := range bad {
		if _, err := Encode(e); err == nil {
			t.Fatalf("case %d unexpectedly succeeded: %+v", i, e)
		}
	}

	validFrame, err := Encode(Envelope{Kind: KindHeartbeat, PeerID: testPeer, Seq: 1, CreatedMS: 10})
	if err != nil {
		t.Fatalf("encode valid: %v", err)
	}
	corrupt := append([]byte(nil), validFrame...)
	corrupt[0] = 'X'
	if _, err := Decode(corrupt); err == nil {
		t.Fatal("expected bad magic failure")
	}
	trailing := append(append([]byte(nil), validFrame...), 0)
	if _, err := Decode(trailing); err == nil {
		t.Fatal("expected trailing byte failure")
	}
}
