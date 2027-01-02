package cpuroute

import (
	"errors"
	"testing"
)

func baseNode(id string) NodeCapabilities {
	return NodeCapabilities{
		NodeID:               id,
		TotalCores:           8,
		BusyCores:            1,
		TotalRAMMiB:          16384,
		FreeRAMMiB:           8192,
		CPUUtilPercent:       25.0,
		ActiveJobs:           0,
		MaxConcurrent:        2,
		Healthy:              true,
		OllamaCPUReady:       true,
		NativeCPUReady:       true,
		NativeParityVerified: false,
		Models:               []string{"qwen2.5:0.5b"},
	}
}

func TestValidatePolicyEnforcesCCR1AndFLM05Floors(t *testing.T) {
	p := DefaultAdmissionPolicy()
	p.ReservedCores = 0
	if !errors.Is(ValidatePolicy(p), ErrInvalidPolicy) {
		t.Fatalf("expected CCR-1 ReservedCores floor error")
	}

	p = DefaultAdmissionPolicy()
	p.ReservedRAMMiB = 512
	if !errors.Is(ValidatePolicy(p), ErrInvalidPolicy) {
		t.Fatalf("expected FLM-05 ReservedRAMMiB floor error")
	}
}

func TestPlanAdmissionHeadroomAndLaneHonesty(t *testing.T) {
	policy := DefaultAdmissionPolicy()
	req := JobRequest{
		Model:          "qwen2.5:0.5b",
		RequiredCores:  2,
		RequiredRAMMiB: 2048,
	}

	// Node has unverified native-cpu: must honestly route to ollama-cpu, never native-cpu.
	nUnverified := baseNode("node-a")
	dec, err := PlanAdmission(policy, []NodeCapabilities{nUnverified}, req)
	if err != nil {
		t.Fatalf("PlanAdmission failed: %v", err)
	}
	if dec.Lane != LaneOllamaCPU || dec.HonestLabel != LabelOllamaCPU {
		t.Fatalf("expected ollama-cpu honest lane, got lane=%q label=%q", dec.Lane, dec.HonestLabel)
	}
	if dec.UsableCores != 6 || dec.RemainingCoresAfter != 4 {
		t.Fatalf("unexpected core accounting: usable=%d rem=%d", dec.UsableCores, dec.RemainingCoresAfter)
	}
	if dec.UsableRAMMiB != 7168 || dec.RemainingRAMAfterMiB != 5120 {
		t.Fatalf("unexpected RAM accounting: usable=%d rem=%d", dec.UsableRAMMiB, dec.RemainingRAMAfterMiB)
	}

	// When native-cpu parity IS verified, default lane prefers native-cpu.
	nVerified := baseNode("node-b")
	nVerified.NativeParityVerified = true
	dec, err = PlanAdmission(policy, []NodeCapabilities{nUnverified, nVerified}, req)
	if err != nil {
		t.Fatalf("PlanAdmission verified failed: %v", err)
	}
	if dec.NodeID != "node-b" || dec.Lane != LaneNativeCPU || dec.HonestLabel != LabelNativeCPU {
		t.Fatalf("expected verified native-cpu node-b, got %+v", dec)
	}

	// Explicit native-cpu without fallback refuses unverified node.
	strictReq := req
	strictReq.PreferredLane = LaneNativeCPU
	strictReq.AllowFallback = false
	dec, err = PlanAdmission(policy, []NodeCapabilities{nUnverified}, strictReq)
	if !errors.Is(err, ErrNoAdmissibleNode) || dec.Admitted {
		t.Fatalf("expected ErrNoAdmissibleNode, got dec=%+v err=%v", dec, err)
	}
	if len(dec.Rejections) != 1 || dec.Rejections[0].Reason != "native_unverified" {
		t.Fatalf("expected native_unverified rejection, got %+v", dec.Rejections)
	}

	// With fallback allowed, routes to ollama-cpu and marks FallbackUsed=true.
	strictReq.AllowFallback = true
	dec, err = PlanAdmission(policy, []NodeCapabilities{nUnverified}, strictReq)
	if err != nil || !dec.FallbackUsed || dec.Lane != LaneOllamaCPU || dec.Reason != "admitted_fallback_ollama_cpu" {
		t.Fatalf("expected fallback to ollama-cpu, got dec=%+v err=%v", dec, err)
	}
}

func TestPlanAdmissionRejectsStarvingNodes(t *testing.T) {
	policy := DefaultAdmissionPolicy()
	req := JobRequest{
		Model:          "qwen2.5:0.5b",
		RequiredCores:  2,
		RequiredRAMMiB: 2048,
	}

	coreStarved := baseNode("core-tight")
	coreStarved.TotalCores = 3
	coreStarved.BusyCores = 1 // 3 - 1 - 1 reserved = 1 usable < 2 required

	ramStarved := baseNode("ram-tight")
	ramStarved.FreeRAMMiB = 3071 // 3071 - 1024 reserved = 2047 < 2048 required

	ramUnderFloor := baseNode("ram-floor")
	ramUnderFloor.FreeRAMMiB = 900 // below 1 GiB reserve floor

	dec, err := PlanAdmission(policy, []NodeCapabilities{coreStarved, ramStarved, ramUnderFloor}, req)
	if !errors.Is(err, ErrNoAdmissibleNode) || dec.Admitted {
		t.Fatalf("expected refusal, got dec=%+v err=%v", dec, err)
	}
	wantReasons := map[string]string{
		"core-tight": "core_headroom_ccr1",
		"ram-tight":  "ram_headroom_flm05",
		"ram-floor":  "ram_headroom_flm05",
	}
	for _, r := range dec.Rejections {
		if wantReasons[r.NodeID] != r.Reason {
			t.Fatalf("node %q got reason %q want %q", r.NodeID, r.Reason, wantReasons[r.NodeID])
		}
	}
}
