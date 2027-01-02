package pooltier

import "testing"

func TestSelectEligibleGroupsAndFailover(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.MinTokS = 10
	cfg.MinVRAMGB = 16
	cfg.MaxMembers = 4

	fast := PoolGroup{
		ID:             "pool-fast",
		Model:          "llama3:8b",
		Healthy:        true,
		Trust:          TrustPrivate,
		MixedTrust:     false,
		SumVRAMGB:      24,
		MeasuredTPS:    30,
		MaxConcurrency: 2,
		Members:        []MemberContribution{{PeerID: "peer-a"}, {PeerID: "peer-b"}},
	}
	slow := fast
	slow.ID = "pool-slow"
	slow.MeasuredTPS = 12
	slow.Members = []MemberContribution{{PeerID: "peer-c"}, {PeerID: "peer-d"}}

	mixed := fast
	mixed.ID = "pool-mixed"
	mixed.MeasuredTPS = 40
	mixed.MixedTrust = true

	saturated := fast
	saturated.ID = "pool-full"
	saturated.MeasuredTPS = 50
	saturated.MaxConcurrency = 1

	groups := []PoolGroup{slow, mixed, saturated, fast}
	req := RouteRequest{
		Model:          "llama3:8b",
		RequiredTrust:  TrustPrivate,
		MinVRAMGB:      16,
		MinTPS:         10,
		InFlightByPool: map[string]int{"pool-full": 1},
	}

	got := SelectEligibleGroups(cfg, groups, req)
	if len(got) != 2 || got[0].ID != "pool-fast" || got[1].ID != "pool-slow" {
		t.Fatalf("unexpected ranking: %+v", got)
	}

	// Failing peer-b removes pool-fast and fails over cleanly to pool-slow.
	next, ok := ReplanAfterFailure(cfg, groups, req, "pool-fast", "peer-b")
	if !ok || next.ID != "pool-slow" {
		t.Fatalf("expected failover to pool-slow, got (%s, %v)", next.ID, ok)
	}

	// Consumer peer exclusion drops pool-slow too.
	req.ExcludedPeers = map[string]bool{"peer-c": true}
	if _, ok := ReplanAfterFailure(cfg, groups, req, "pool-fast", "peer-b"); ok {
		t.Fatalf("expected no eligible group when all pools contain excluded peers")
	}

	// Disabled config fails closed.
	cfg.Enabled = false
	if len(SelectEligibleGroups(cfg, groups, req)) != 0 {
		t.Fatalf("disabled config must return no groups")
	}
}
