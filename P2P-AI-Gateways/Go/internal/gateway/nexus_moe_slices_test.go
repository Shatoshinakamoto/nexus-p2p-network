package gateway

import "testing"

func TestPlanMoEExpertSlicesBalancedAndDeterministic(t *testing.T) {
	req := MoEPlanRequest{Model: "mixtral:8x7b", TotalExperts: 4, TopK: 2, MinTrust: TrustTrusted, Replication: 1}
	adverts := []MoEExpertAdvert{
		{NodeID: "node-a", Model: "mixtral:8x7b", Trust: TrustTrusted, TotalExpert: 4, ExpertIDs: []int{0, 1, 2, 3}, FreeVRAMMB: 16000},
		{NodeID: "node-b", Model: "mixtral:8x7b", Trust: TrustPrivate, TotalExpert: 4, ExpertIDs: []int{0, 1, 2, 3}, FreeVRAMMB: 16000},
		// Untrusted node must be ignored.
		{NodeID: "node-pub", Model: "mixtral:8x7b", Trust: TrustPublic, TotalExpert: 4, ExpertIDs: []int{0, 1, 2, 3}, FreeVRAMMB: 64000},
	}
	p1, err := PlanMoEExpertSlices(req, adverts)
	if err != nil {
		t.Fatalf("PlanMoEExpertSlices failed: %v", err)
	}
	p2, err := PlanMoEExpertSlices(req, adverts)
	if err != nil || p1.PlanID != p2.PlanID {
		t.Fatalf("expected deterministic plan_id: %q vs %q (err=%v)", p1.PlanID, p2.PlanID, err)
	}
	if len(p1.Assignments) != 2 {
		t.Fatalf("expected balanced split across 2 trusted nodes, got %+v", p1.Assignments)
	}
	for _, a := range p1.Assignments {
		if a.NodeID == "node-pub" {
			t.Fatal("untrusted public node selected for trusted MoE plan")
		}
		if len(a.ExpertIDs) != 2 {
			t.Fatalf("expected 2 experts per node, got %+v", p1.Assignments)
		}
	}
}

func TestPlanMoEExpertSlicesReplicationAndRefusals(t *testing.T) {
	req := MoEPlanRequest{Model: "m", TotalExperts: 2, TopK: 1, MinTrust: TrustPublic, Replication: 2}
	oneNode := []MoEExpertAdvert{
		{NodeID: "n1", Model: "m", Trust: TrustPublic, TotalExpert: 2, ExpertIDs: []int{0, 1}, FreeVRAMMB: 8000},
	}
	if _, err := PlanMoEExpertSlices(req, oneNode); err == nil {
		t.Fatal("expected replication=2 with 1 node to fail closed")
	}
	twoNodes := append(oneNode, MoEExpertAdvert{NodeID: "n2", Model: "m", Trust: TrustPublic, TotalExpert: 2, ExpertIDs: []int{0, 1}, FreeVRAMMB: 8000})
	p, err := PlanMoEExpertSlices(req, twoNodes)
	if err != nil || len(p.Assignments) != 2 {
		t.Fatalf("expected 2 replicas across 2 nodes, got %+v (err=%v)", p, err)
	}
	if err := ValidateMoEExpertAdvert(MoEExpertAdvert{NodeID: "n1", Model: "m", TotalExpert: 4, ExpertIDs: []int{1, 1}}); err == nil {
		t.Fatal("expected duplicate expert id to be rejected")
	}
	if err := ValidateMoEExpertAdvert(MoEExpertAdvert{NodeID: "n1", Model: "m", TotalExpert: 4, ExpertIDs: []int{4}}); err == nil {
		t.Fatal("expected out-of-range expert id to be rejected")
	}
}
