package gateway

import "testing"

func TestSubthreadValidationAndDynamicScaleDefaultOff(t *testing.T) {
	// Default AllowDynamicScale=false refuses paid peer scaling (CCR-2).
	req := SubthreadJobRequest{
		ParentThreadID:    "th_orch",
		SubthreadID:       "th_sub_1",
		Goal:              "Implement parser",
		CapabilityTier:    TierWorker,
		ExecutionMode:     "parallel",
		AllowDynamicScale: false,
		PeerTier:          PeerTierPaid,
		BudgetCents:       50,
	}
	if err := req.Validate(); err == nil {
		t.Fatal("expected paid scaling to be refused when AllowDynamicScale is false")
	}

	// Missing goal is refused.
	req.AllowDynamicScale = true
	req.Goal = "  "
	if err := req.Validate(); err == nil {
		t.Fatal("expected empty goal to be refused")
	}
}

func TestSubthreadOrchestratorRoutingAndLoadBalancing(t *testing.T) {
	peers := []PeerCandidate{
		{PeerID: "peer-worker-fast", IsOrchestratorTier: false, Tier: PeerTierFree, QueueDepth: 0, LatencyMs: 20, FreeVRAMMB: 8192, Reliability: 0.98, Healthy: true},
		{PeerID: "peer-orch-busy", IsOrchestratorTier: true, Tier: PeerTierFree, QueueDepth: 6, LatencyMs: 120, FreeVRAMMB: 24576, Reliability: 0.95, Healthy: true},
		{PeerID: "peer-orch-ready", IsOrchestratorTier: true, Tier: PeerTierFree, QueueDepth: 1, LatencyMs: 30, FreeVRAMMB: 24576, Reliability: 0.99, Healthy: true},
	}

	// Orchestrator/sync tier prefers peer-orch-ready over busy orchestrator and non-orchestrator worker.
	syncReq := SubthreadJobRequest{
		ParentThreadID: "th_orch",
		SubthreadID:    "th_sync",
		Goal:           "Reconcile diffs",
		CapabilityTier: TierSync,
		ExecutionMode:  "sync-merge",
		PeerTier:       PeerTierFree,
	}
	chosen, err := SelectSubthreadPeer(syncReq, peers)
	if err != nil {
		t.Fatalf("SelectSubthreadPeer(sync): %v", err)
	}
	if chosen.PeerID != "peer-orch-ready" {
		t.Fatalf("expected peer-orch-ready, got %s", chosen.PeerID)
	}

	// Budget cap refuses over-budget paid peers (P2P-ORCH-04).
	paidPeers := []PeerCandidate{
		{PeerID: "peer-paid-expensive", IsOrchestratorTier: true, Tier: PeerTierPaid, PriceCentsPerCall: 200, Reliability: 0.99, Healthy: true},
	}
	paidReq := SubthreadJobRequest{
		ParentThreadID:    "th_orch",
		SubthreadID:       "th_paid",
		Goal:              "Heavy compile",
		CapabilityTier:    TierWorker,
		AllowDynamicScale: true,
		PeerTier:          PeerTierPaid,
		BudgetCents:       50,
	}
	if _, err := SelectSubthreadPeer(paidReq, paidPeers); err == nil {
		t.Fatal("expected over-budget paid peer to be refused")
	}
}

func TestSubthreadBoardDispatchAndComplete(t *testing.T) {
	board := NewSubthreadBoard()
	peers := []PeerCandidate{
		{PeerID: "peer-a", Tier: PeerTierFree, Reliability: 0.99, Healthy: true},
		{PeerID: "peer-b", Tier: PeerTierFree, QueueDepth: 1, Reliability: 0.95, Healthy: true},
	}
	for _, id := range []string{"sub-1", "sub-2"} {
		res, err := board.Dispatch(SubthreadJobRequest{
			ParentThreadID: "orch-main",
			SubthreadID:    id,
			Goal:           "Work on " + id,
			CapabilityTier: TierWorker,
			ExecutionMode:  "parallel",
			PeerTier:       PeerTierFree,
		}, peers)
		if err != nil {
			t.Fatalf("Dispatch(%s): %v", id, err)
		}
		if res.Status != "dispatched" {
			t.Fatalf("unexpected status: %s", res.Status)
		}
		if err := board.Complete(id, "Done "+id, "diff --git a/"+id); err != nil {
			t.Fatalf("Complete(%s): %v", id, err)
		}
	}
	list := board.ListByParent("orch-main")
	if len(list) != 2 || list[0].Status != "completed" || list[1].DiffPatch == "" {
		t.Fatalf("unexpected board results: %+v", list)
	}
}
