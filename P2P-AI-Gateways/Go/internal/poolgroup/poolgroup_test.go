package poolgroup

import (
	"errors"
	"math"
	"testing"
)

func TestBuildSpeedGateTrustConcurrencyAndDeparture(t *testing.T) {
	rules := []TierRule{
		{Name: "mid", MinVRAMGB: 16, MinTPS: 5},
		{Name: "apex", MinVRAMGB: 48, MinTPS: 25},
	}

	// Slow pool with plenty of VRAM must NOT claim apex (NSR-21).
	slowGroup, err := Build("pg-slow", "qwen2.5:32b", 64, []Member{
		{PeerID: "peer-b", LayerStart: 32, LayerEnd: 64, VRAMGB: 32, MaxConcurrency: 2, Trust: TrustPrivate, Healthy: true, MeasuredTPS: 12},
		{PeerID: "peer-a", LayerStart: 0, LayerEnd: 32, VRAMGB: 32, MaxConcurrency: 5, Trust: TrustPrivate, Healthy: true, MeasuredTPS: 40},
	}, rules)
	if err != nil {
		t.Fatalf("Build slowGroup failed: %v", err)
	}
	if slowGroup.SumVRAMGB != 64 || slowGroup.MeasuredTPS != 12 {
		t.Fatalf("unexpected VRAM/TPS: %+v", slowGroup)
	}
	if slowGroup.Tier != "mid" {
		t.Fatalf("expected mid (speed-gated), got %q", slowGroup.Tier)
	}
	if slowGroup.MaxConcurrency != 2 {
		t.Fatalf("expected min-member concurrency 2, got %d", slowGroup.MaxConcurrency)
	}
	if !slowGroup.CanRoutePrivate() {
		t.Fatalf("pure private healthy group should allow private routing")
	}

	// Fast pure-private pool qualifies for apex.
	fastGroup, err := Build("pg-fast", "qwen2.5:32b", 64, []Member{
		{PeerID: "peer-1", LayerStart: 0, LayerEnd: 32, VRAMGB: 32, MaxConcurrency: 3, Trust: TrustPrivate, Healthy: true, MeasuredTPS: 30},
		{PeerID: "peer-2", LayerStart: 32, LayerEnd: 64, VRAMGB: 32, MaxConcurrency: 4, Trust: TrustPrivate, Healthy: true, MeasuredTPS: 28},
	}, rules)
	if err != nil {
		t.Fatalf("Build fastGroup failed: %v", err)
	}
	if fastGroup.Tier != "apex" {
		t.Fatalf("expected apex, got %q", fastGroup.Tier)
	}

	// Fast member departure flags NeedsReplan and clears tier immediately (NSR-23).
	if err := fastGroup.RecordMemberDeparture("peer-99", "timeout"); !errors.Is(err, ErrMemberNotFound) {
		t.Fatalf("expected ErrMemberNotFound, got %v", err)
	}
	if err := fastGroup.RecordMemberDeparture("peer-2", "conn\nreset"); err != nil {
		t.Fatalf("RecordMemberDeparture failed: %v", err)
	}
	if fastGroup.Healthy || !fastGroup.NeedsReplan || fastGroup.Tier != "" || fastGroup.DepartedPeerID != "peer-2" {
		t.Fatalf("departure did not fail group fast: %+v", fastGroup)
	}
	if fastGroup.ReplanReason != "connreset" {
		t.Fatalf("expected control chars stripped from reason, got %q", fastGroup.ReplanReason)
	}
	if fastGroup.CanRoutePrivate() || fastGroup.EligibleForTrust(TrustPublic) {
		t.Fatalf("degraded group must reject all routing")
	}

	// Mixed-trust group lowers trust to minimum and forbids private routing (NSR-26).
	mixed, err := Build("pg-mixed", "qwen2.5:14b", 40, []Member{
		{PeerID: "priv-1", LayerStart: 0, LayerEnd: 20, VRAMGB: 16, MaxConcurrency: 2, Trust: TrustPrivate, Healthy: true, MeasuredTPS: 20},
		{PeerID: "pub-1", LayerStart: 20, LayerEnd: 40, VRAMGB: 16, MaxConcurrency: 2, Trust: TrustPublic, Healthy: true, MeasuredTPS: 20},
	}, rules)
	if err != nil {
		t.Fatalf("Build mixed failed: %v", err)
	}
	if mixed.Trust != TrustPublic || !mixed.MixedTrust {
		t.Fatalf("expected lowest trust=public and MixedTrust=true, got %+v", mixed)
	}
	if mixed.CanRoutePrivate() || mixed.EligibleForTrust(TrustTrusted) {
		t.Fatalf("mixed-trust group must block private and trusted routing")
	}
	if !mixed.EligibleForTrust(TrustPublic) {
		t.Fatalf("mixed-trust healthy group should remain usable for public requests")
	}
}

func TestBuildRejectsGapsInvalidFloatsAndBounds(t *testing.T) {
	// Gap in layer cover.
	if _, err := Build("pg-gap", "model", 32, []Member{
		{PeerID: "a", LayerStart: 0, LayerEnd: 10, VRAMGB: 8, MaxConcurrency: 1, Trust: TrustPublic, Healthy: true, MeasuredTPS: 10},
		{PeerID: "b", LayerStart: 12, LayerEnd: 32, VRAMGB: 8, MaxConcurrency: 1, Trust: TrustPublic, Healthy: true, MeasuredTPS: 10},
	}, nil); !errors.Is(err, ErrIncompleteCover) {
		t.Fatalf("expected ErrIncompleteCover, got %v", err)
	}
	// NaN VRAM.
	if _, err := Build("pg-nan", "model", 8, []Member{
		{PeerID: "a", LayerStart: 0, LayerEnd: 8, VRAMGB: math.NaN(), MaxConcurrency: 1, Trust: TrustPublic, Healthy: true, MeasuredTPS: 10},
	}, nil); !errors.Is(err, ErrInvalidGroup) {
		t.Fatalf("expected ErrInvalidGroup for NaN VRAM, got %v", err)
	}
	// Unmeasured TPS prevents claiming speed-gated tier.
	g, err := Build("pg-unmeas", "model", 8, []Member{
		{PeerID: "a", LayerStart: 0, LayerEnd: 8, VRAMGB: 64, MaxConcurrency: 1, Trust: TrustPublic, Healthy: true, MeasuredTPS: 0},
	}, []TierRule{{Name: "apex", MinVRAMGB: 16, MinTPS: 1}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if g.Tier != "" {
		t.Fatalf("unmeasured group must not claim tier, got %q", g.Tier)
	}
}

func TestSplitCreditsProportionalExactSum(t *testing.T) {
	// Weights: a = 10*100 = 1000, b = 20*100 = 2000, c = 10*300 = 3000 -> total 6000 (1:2:3).
	shares, err := SplitCredits(1000, []CreditWork{
		{PeerID: "a", Layers: 10, DurationMS: 100},
		{PeerID: "b", Layers: 20, DurationMS: 100},
		{PeerID: "c", Layers: 10, DurationMS: 300},
	})
	if err != nil {
		t.Fatalf("SplitCredits failed: %v", err)
	}
	var sum uint64
	for _, s := range shares {
		sum += s.Units
	}
	if sum != 1000 {
		t.Fatalf("expected exact sum 1000, got %d (%+v)", sum, shares)
	}
	if shares[0].Units != 167 || shares[1].Units != 333 || shares[2].Units != 500 {
		t.Fatalf("unexpected largest-remainder shares: %+v", shares)
	}

	// Overflow protection (CWE-190).
	if _, err := SplitCredits(100, []CreditWork{
		{PeerID: "big", Layers: math.MaxInt, DurationMS: math.MaxInt64},
	}); !errors.Is(err, ErrInvalidSplit) {
		t.Fatalf("expected ErrInvalidSplit on overflow, got %v", err)
	}
	// Duplicate peer.
	if _, err := SplitCredits(100, []CreditWork{
		{PeerID: "dup", Layers: 1, DurationMS: 10},
		{PeerID: "dup", Layers: 1, DurationMS: 10},
	}); !errors.Is(err, ErrInvalidSplit) {
		t.Fatalf("expected ErrInvalidSplit on duplicate peer, got %v", err)
	}
}
