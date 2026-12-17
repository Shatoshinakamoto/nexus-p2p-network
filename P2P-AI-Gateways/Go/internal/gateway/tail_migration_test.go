package gateway

import "testing"

func TestTailMigrationAndSpeculativeAccounting(t *testing.T) {
	tm := NewTailMigrator()
	rep := NewReputationLedger()
	// Mark bad-peer quarantined via an invalid receipt.
	_ = rep.Record(ComputeReceipt{JobID: "j1", PeerID: "bad-peer"}, "", false)

	tm.Register(TailShardSession{
		SessionID:        "sess-1",
		ModelID:          "qwen2.5-32b",
		HeadLayerEnd:     46,
		TailLayerStart:   46,
		ActiveTailPeerID: "tail-a",
	})

	rate, err := tm.RecordSpeculativeBatch("sess-1", 8, 6)
	if err != nil || rate != 0.75 {
		t.Fatalf("unexpected speculative acceptance rate: %v %v", rate, err)
	}

	nextPeer, err := tm.FailoverTail("sess-1", []string{"tail-a", "bad-peer", "tail-b"}, rep)
	if err != nil || nextPeer != "tail-b" {
		t.Fatalf("expected failover to tail-b skipping quarantined bad-peer, got %q err=%v", nextPeer, err)
	}
}
