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

func TestMoEPlanEndpointGatedAndAuthScoped(t *testing.T) {
	off := setupAttach(t, nil)
	eq(t, off.call("POST", "/v1/nexus/swarm/moe-plan", off.userKey(-1), Map{}).status, 404, "swarm off")

	ae := setupAttach(t, func(c *Config) { c.Fabric.NexusSwarm = "on" })
	user := ae.call("POST", "/v1/admin/keys", adminKey, Map{"name": "u", "min_trust": "public"}).json["key"].(string) // the nodes below are unknown here, so public
	body := Map{
		"request": Map{
			"model":         "mixtral:8x7b",
			"total_experts": 4,
			"top_k":         2,
			"min_trust":     0,
			"replication":   1,
		},
		"adverts": []any{
			Map{"node_id": "n1", "model": "mixtral:8x7b", "trust": 1, "total_experts": 4, "expert_ids": []any{0, 1}, "free_vram_mb": 16000},
			Map{"node_id": "n2", "model": "mixtral:8x7b", "trust": 1, "total_experts": 4, "expert_ids": []any{2, 3}, "free_vram_mb": 16000},
		},
	}
	eq(t, ae.call("POST", "/v1/nexus/swarm/moe-plan", "", body).status, 401, "no key")
	r := ae.call("POST", "/v1/nexus/swarm/moe-plan", user, body)
	if r.status != 200 || r.json["object"] != "nexus.swarm.moe_plan" {
		t.Fatalf("moe-plan 200 expected, got %d %s", r.status, r.text)
	}
	// SECURITY: the caller's word on a node's trust counts for nothing: unknown nodes are public (CWE-807).
	body["request"].(Map)["min_trust"] = 1
	eq(t, ae.call("POST", "/v1/nexus/swarm/moe-plan", user, body).status, 422, "claimed trust of unknown nodes")
	// Missing expert coverage fails closed with 422.
	bad := Map{
		"request": Map{"model": "mixtral:8x7b", "total_experts": 4, "top_k": 2, "min_trust": 1, "replication": 1},
		"adverts": []any{
			Map{"node_id": "n1", "model": "mixtral:8x7b", "trust": 1, "total_experts": 4, "expert_ids": []any{0, 1}, "free_vram_mb": 16000},
		},
	}
	eq(t, ae.call("POST", "/v1/nexus/swarm/moe-plan", user, bad).status, 422, "incomplete coverage")
}
