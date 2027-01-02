package pooltier

import (
	"errors"
	"testing"
)

func TestBuildAndVerifyPoolReceipt(t *testing.T) {
	shares := []SplitShare{
		{PeerID: "peer-b", Layers: 16, ActiveMS: 1000, MicroUSDCent: 600},
		{PeerID: "peer-a", Layers: 16, ActiveMS: 500, MicroUSDCent: 400},
	}
	rec, err := BuildPoolReceipt("job-1", "pool-1", "qwen:7b", 1000, shares)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Canonical ordering places peer-a before peer-b.
	if rec.Shares[0].PeerID != "peer-a" {
		t.Fatalf("expected canonical sort, got %+v", rec.Shares)
	}
	if err := VerifyPoolReceipt(rec); err != nil {
		t.Fatalf("verify valid receipt failed: %v", err)
	}
	// Tampering fails closed.
	tampered := rec
	tampered.TotalMicroUSD = 1001
	if err := VerifyPoolReceipt(tampered); !errors.Is(err, ErrInvalidReceipt) {
		t.Fatalf("tampered total expected ErrInvalidReceipt, got %v", err)
	}
	// Sum mismatch refused.
	if _, err := BuildPoolReceipt("job-1", "pool-1", "qwen:7b", 999, shares); !errors.Is(err, ErrInvalidReceipt) {
		t.Fatalf("conservation mismatch expected ErrInvalidReceipt, got %v", err)
	}
	// Duplicate peer refused.
	dup := []SplitShare{shares[0], shares[0]}
	if _, err := BuildPoolReceipt("job-1", "pool-1", "qwen:7b", 1200, dup); !errors.Is(err, ErrInvalidReceipt) {
		t.Fatalf("duplicate peer expected ErrInvalidReceipt, got %v", err)
	}
}
