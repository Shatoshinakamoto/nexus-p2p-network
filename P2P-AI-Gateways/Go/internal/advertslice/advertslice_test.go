package advertslice

import (
	"errors"
	"testing"
)

func TestValidateHandshakeLimits(t *testing.T) {
	def := DefaultHandshakeLimits()
	chk, err := ValidateHandshakeLimits(def, true)
	if err != nil {
		t.Fatalf("ValidateHandshakeLimits(default) failed: %v", err)
	}
	if chk.ConsumesJobSlot || !chk.KeepLastOnBusy {
		t.Fatalf("unexpected handshake check: %+v", chk)
	}

	inside := def
	inside.OutsideConcurrencyCap = false
	if _, err := ValidateHandshakeLimits(inside, true); !errors.Is(err, ErrHandshakeCapViolation) {
		t.Fatalf("expected ErrHandshakeCapViolation, got %v", err)
	}
	chk2, err := ValidateHandshakeLimits(inside, false)
	if err != nil || !chk2.ConsumesJobSlot {
		t.Fatalf("expected allowed inside-cap check, got %+v err=%v", chk2, err)
	}

	bad := def
	bad.MaxBodyBytes = MinBodyBytes - 1
	if _, err := ValidateHandshakeLimits(bad, false); !errors.Is(err, ErrInvalidLimits) {
		t.Fatalf("expected ErrInvalidLimits, got %v", err)
	}
}

func TestVerifyP2PAdvert(t *testing.T) {
	chk, err := VerifyP2PAdvert(AdvertPayload{
		NodeID: "orch-1",
		Role:   "dev-orchestrator",
		OS:     "mac",
		OpenSlots: map[string]int{
			"big_nexus":     10,
			"small_ollama":  20,
			"tools_macos":   3,
			"tools_linux":   3,
			"tools_windows": 3,
		},
	})
	if err != nil {
		t.Fatalf("VerifyP2PAdvert failed: %v", err)
	}
	if chk.CanonicalOS != "macos" || chk.AdvertOS != "mac" || chk.TotalSlots != 39 || chk.ToolsSlots != 9 {
		t.Fatalf("unexpected advert check: %+v", chk)
	}

	cases := []struct {
		name string
		a    AdvertPayload
		want error
	}{
		{"bad_role", AdvertPayload{NodeID: "n1", Role: "miner"}, ErrInvalidRole},
		{"bad_os", AdvertPayload{NodeID: "n1", Role: "contributor", OS: "beos"}, ErrInvalidOS},
		{"unknown_slot", AdvertPayload{NodeID: "n1", Role: "gateway", OpenSlots: map[string]int{"huge": 1}}, ErrInvalidSlotKey},
		{"cap_exceeded", AdvertPayload{NodeID: "n1", Role: "dev-orchestrator", OpenSlots: map[string]int{"big_ollama": 6}}, ErrSlotCapExceeded},
		{"contributor_open_slots", AdvertPayload{NodeID: "n1", Role: "contributor", OpenSlots: map[string]int{"small_ollama": 1}}, ErrSlotCapExceeded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := VerifyP2PAdvert(tc.a); !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
}

func TestCheckMoEAssignments(t *testing.T) {
	policy := DefaultMoEPolicy() // RAMFloorMiB = 1024, RequireCompleteCoverage = true
	nodes := []NodeCapacity{
		{NodeID: "node-a", TotalRAMMiB: 16384, ReservedRAMMiB: 2048, AvailableRAMMiB: 12288, MaxExperts: 2, Healthy: true},
		{NodeID: "node-b", TotalRAMMiB: 16384, ReservedRAMMiB: 2048, AvailableRAMMiB: 12288, MaxExperts: 2, Healthy: true},
	}
	plan := []ExpertSlice{
		{LayerIndex: 0, ExpertIndex: 0, RequiredRAMMiB: 4096, NodeID: "node-a"},
		{LayerIndex: 0, ExpertIndex: 1, RequiredRAMMiB: 4096, NodeID: "node-a"},
		{LayerIndex: 1, ExpertIndex: 0, RequiredRAMMiB: 4096, NodeID: "node-b"},
		{LayerIndex: 1, ExpertIndex: 1, RequiredRAMMiB: 4096, NodeID: "node-b"},
	}

	rep, err := CheckMoEAssignments(policy, nodes, 2, 2, plan)
	if err != nil {
		t.Fatalf("CheckMoEAssignments failed: %v", err)
	}
	if rep.ExpectedSlices != 4 || rep.AssignedSlices != 4 || len(rep.NodeSummaries) != 2 {
		t.Fatalf("unexpected MoE report: %+v", rep)
	}
	if rep.NodeSummaries[0].HeadroomRAMMiB != 4096 || rep.NodeSummaries[0].UsedRAMMiB != 8192 {
		t.Fatalf("unexpected node summary: %+v", rep.NodeSummaries[0])
	}

	// Duplicate expert ownership rejected.
	dupPlan := append([]ExpertSlice(nil), plan...)
	dupPlan[3] = ExpertSlice{LayerIndex: 0, ExpertIndex: 0, RequiredRAMMiB: 1024, NodeID: "node-b"}
	if _, err := CheckMoEAssignments(policy, nodes, 2, 2, dupPlan); !errors.Is(err, ErrDuplicateExpertOwner) {
		t.Fatalf("expected ErrDuplicateExpertOwner, got %v", err)
	}

	// RAM floor breach rejected (8192 + 4096 = 12288 leaves 0 headroom < 1024 floor).
	tightNodes := []NodeCapacity{
		{NodeID: "node-a", TotalRAMMiB: 16384, ReservedRAMMiB: 2048, AvailableRAMMiB: 9000, MaxExperts: 4, Healthy: true},
		{NodeID: "node-b", TotalRAMMiB: 16384, ReservedRAMMiB: 2048, AvailableRAMMiB: 12288, MaxExperts: 4, Healthy: true},
	}
	if _, err := CheckMoEAssignments(policy, tightNodes, 2, 2, plan); !errors.Is(err, ErrRAMFloorViolated) {
		t.Fatalf("expected ErrRAMFloorViolated, got %v", err)
	}

	// Unhealthy node rejected.
	sickNodes := []NodeCapacity{
		{NodeID: "node-a", TotalRAMMiB: 16384, ReservedRAMMiB: 2048, AvailableRAMMiB: 12288, MaxExperts: 4, Healthy: false},
		{NodeID: "node-b", TotalRAMMiB: 16384, ReservedRAMMiB: 2048, AvailableRAMMiB: 12288, MaxExperts: 4, Healthy: true},
	}
	if _, err := CheckMoEAssignments(policy, sickNodes, 2, 2, plan); !errors.Is(err, ErrUnhealthyNode) {
		t.Fatalf("expected ErrUnhealthyNode, got %v", err)
	}

	// Missing expert rejected when RequireCompleteCoverage=true.
	if _, err := CheckMoEAssignments(policy, nodes, 2, 2, plan[:3]); !errors.Is(err, ErrMissingExpert) {
		t.Fatalf("expected ErrMissingExpert, got %v", err)
	}
}
