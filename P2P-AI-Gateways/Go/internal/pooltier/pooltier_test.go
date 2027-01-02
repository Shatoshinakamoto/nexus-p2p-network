package pooltier

import (
	"errors"
	"testing"
)

func TestBuildPoolGroupAndGates(t *testing.T) {
	rules := []TierRule{
		{Name: "edge", MinVRAMGB: 8, MinTPS: 1},
		{Name: "mid", MinVRAMGB: 24, MinTPS: 12},
		{Name: "apex", MinVRAMGB: 64, MinTPS: 15},
	}
	members := []MemberContribution{
		{PeerID: "peer-b", LayerStart: 16, LayerEnd: 32, VRAMGB: 8, MaxConcurrency: 2, Trust: TrustTrusted, Healthy: true, MeasuredTPS: 18},
		{PeerID: "peer-a", LayerStart: 0, LayerEnd: 16, VRAMGB: 8, MaxConcurrency: 4, Trust: TrustPublic, Healthy: true, MeasuredTPS: 20},
		{PeerID: "peer-c", LayerStart: 32, LayerEnd: 48, VRAMGB: 8, MaxConcurrency: 3, Trust: TrustTrusted, Healthy: true, MeasuredTPS: 14},
	}
	g, err := BuildPoolGroup("pg-1", "qwen3:30b", 48, members, rules)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if g.SumVRAMGB != 24 || g.MeasuredTPS != 14 || g.Tier != "mid" {
		t.Fatalf("unexpected placement: vram=%v tps=%v tier=%s", g.SumVRAMGB, g.MeasuredTPS, g.Tier)
	}
	if g.MaxConcurrency != 2 || g.Trust != TrustPublic || !g.MixedTrust || !g.Healthy {
		t.Fatalf("unexpected invariants: %+v", g)
	}
	if !g.EligibleForTrust(TrustPublic) || g.EligibleForTrust(TrustTrusted) || g.EligibleForTrust(TrustPrivate) {
		t.Fatal("lowest-member trust invariant violated")
	}

	// Slow pool (24 GB, 5 tps) must NOT claim mid tier (NSR-21 speed gate).
	members[2].MeasuredTPS = 5
	slow, err := BuildPoolGroup("pg-slow", "qwen3:30b", 48, members, rules)
	if err != nil || slow.Tier != "edge" {
		t.Fatalf("speed gate failed: tier=%s err=%v", slow.Tier, err)
	}

	// Unhealthy member marks entire group unavailable (NSR-23).
	members[1].Healthy = false
	bad, err := BuildPoolGroup("pg-bad", "qwen3:30b", 48, members, rules)
	if err != nil || bad.Healthy || bad.EligibleForTrust(TrustPublic) {
		t.Fatalf("unhealthy member must disable pool: healthy=%v err=%v", bad.Healthy, err)
	}

	// Gap / overlap must fail closed.
	gap := []MemberContribution{
		{PeerID: "a", LayerStart: 0, LayerEnd: 10, VRAMGB: 8, MaxConcurrency: 1, Healthy: true},
		{PeerID: "b", LayerStart: 12, LayerEnd: 24, VRAMGB: 8, MaxConcurrency: 1, Healthy: true},
	}
	if _, err := BuildPoolGroup("pg-gap", "m", 24, gap, rules); !errors.Is(err, ErrIncompleteCover) {
		t.Fatalf("expected ErrIncompleteCover, got %v", err)
	}
}

func TestSplitCreditsConservesFunds(t *testing.T) {
	work := []SplitShare{
		{PeerID: "peer-a", Layers: 16, ActiveMS: 100},
		{PeerID: "peer-b", Layers: 16, ActiveMS: 100},
		{PeerID: "peer-c", Layers: 16, ActiveMS: 100},
	}
	shares, err := SplitCredits(1000, work)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	var sum uint64
	for _, s := range shares {
		sum += s.MicroUSDCent
	}
	if sum != 1000 {
		t.Fatalf("credit conservation violated: sum=%d want=1000", sum)
	}
	if shares[0].MicroUSDCent != 334 || shares[1].MicroUSDCent != 333 || shares[2].MicroUSDCent != 333 {
		t.Fatalf("deterministic remainder tie-break unexpected: %+v", shares)
	}
}
