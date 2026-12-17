package gateway

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
)

func TestComputeReceiptVerificationAndQuarantine(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	ledger := NewReputationLedger()

	rec := ComputeReceipt{
		JobID:           "job-42",
		PeerID:          "peer-gpu-1",
		ModelID:         "qwen2.5-32b",
		Engine:          "nexus-engine",
		OutputSHA256:    strings.Repeat("a", 64),
		SpotCheckSHA256: strings.Repeat("b", 64),
		ElapsedMs:       185,
		PeerPubkeyHex:   pubHex,
	}
	rec.SignatureHex = hex.EncodeToString(ed25519.Sign(priv, rec.CanonicalBytes()))

	if err := ledger.Record(rec, pubHex, true); err != nil {
		t.Fatalf("valid receipt rejected: %v", err)
	}
	st := ledger.Status("peer-gpu-1")
	if st.VerifiedOK != 1 || st.Quarantined {
		t.Fatalf("unexpected status after valid receipt: %+v", st)
	}

	// Tampered output hash must fail and quarantine peer.
	bad := rec
	bad.OutputSHA256 = strings.Repeat("f", 64)
	if err := ledger.Record(bad, pubHex, true); err == nil {
		t.Fatal("tampered receipt accepted")
	}
	st = ledger.Status("peer-gpu-1")
	if !st.Quarantined || st.Failed != 1 {
		t.Fatalf("peer not quarantined after tampered receipt: %+v", st)
	}
}
