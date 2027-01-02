package pipeline3

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func sampleModelDigest() string {
	return strings.Repeat("ab", 32)
}

func sampleThreeStagePlan() Plan {
	return Plan{
		PlanID:                 "plan-3stage-01",
		ModelSHA256:            sampleModelDigest(),
		GatewayPeerID:          "gw-coord-01",
		TotalLayers:            30,
		IssuedAtMS:             1_000,
		ExpiresAtMS:            61_000,
		GatewayActivationBytes: 0,
		Stages: []StageNode{
			{StageIndex: 0, Role: RoleHead, PeerID: "peer-head", StartLayer: 0, EndLayer: 10, MemoryBudgetBytes: 8 << 30},
			{StageIndex: 1, Role: RoleMiddle, PeerID: "peer-mid", StartLayer: 10, EndLayer: 20, MemoryBudgetBytes: 8 << 30},
			{StageIndex: 2, Role: RoleTail, PeerID: "peer-tail", StartLayer: 20, EndLayer: 30, MemoryBudgetBytes: 8 << 30},
		},
		Edges: []TransferEdge{
			{FromPeerID: "peer-head", ToPeerID: "peer-mid", Kind: EdgeActivation, ViaGateway: false, ActivationBytes: 4096},
			{FromPeerID: "peer-mid", ToPeerID: "peer-tail", Kind: EdgeActivation, ViaGateway: false, ActivationBytes: 4096},
			{FromPeerID: "peer-tail", ToPeerID: "peer-head", Kind: EdgeTokenReturn, ViaGateway: false, TokenReturnBytes: 128},
			{FromPeerID: "gw-coord-01", ToPeerID: "peer-head", Kind: EdgeControl, ViaGateway: true},
			{FromPeerID: "gw-coord-01", ToPeerID: "peer-mid", Kind: EdgeControl, ViaGateway: true},
			{FromPeerID: "gw-coord-01", ToPeerID: "peer-tail", Kind: EdgeControl, ViaGateway: true},
		},
	}
}

func TestValidatePlanDirectPeerToPeer(t *testing.T) {
	plan := sampleThreeStagePlan()
	report, err := ValidatePlan(plan, DefaultPlanPolicy())
	if err != nil {
		t.Fatalf("expected valid 3-stage plan, got: %v", err)
	}
	if !report.Valid || report.StageCount != 3 || report.ActivationHops != 2 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if report.GatewayActivationBytes != 0 || report.DirectActivationBytes != 8192 || report.TokenReturnBytes != 128 {
		t.Fatalf("unexpected byte accounting: %+v", report)
	}
	if report.ControlEdges != 3 {
		t.Fatalf("expected 3 control edges, got %d", report.ControlEdges)
	}
	if err := VerifyPlanDigest(plan, report.Digest); err != nil {
		t.Fatalf("digest verify failed: %v", err)
	}
	// Edge order must not change canonical digest.
	plan.Edges[0], plan.Edges[2] = plan.Edges[2], plan.Edges[0]
	if err := VerifyPlanDigest(plan, report.Digest); err != nil {
		t.Fatalf("expected order-invariant digest, got: %v", err)
	}
}

func TestValidatePlanRejectsGatewayActivationAndBadTopologies(t *testing.T) {
	t.Run("nonzero_gateway_bytes", func(t *testing.T) {
		p := sampleThreeStagePlan()
		p.GatewayActivationBytes = 1
		if _, err := ValidatePlan(p, DefaultPlanPolicy()); !errors.Is(err, ErrGatewayActivation) {
			t.Fatalf("want ErrGatewayActivation, got %v", err)
		}
	})
	t.Run("activation_via_gateway", func(t *testing.T) {
		p := sampleThreeStagePlan()
		p.Edges[0].ViaGateway = true
		if _, err := ValidatePlan(p, DefaultPlanPolicy()); !errors.Is(err, ErrGatewayActivation) {
			t.Fatalf("want ErrGatewayActivation, got %v", err)
		}
	})
	t.Run("control_carries_activation", func(t *testing.T) {
		p := sampleThreeStagePlan()
		p.Edges[3].ActivationBytes = 16
		if _, err := ValidatePlan(p, DefaultPlanPolicy()); !errors.Is(err, ErrGatewayActivation) {
			t.Fatalf("want ErrGatewayActivation, got %v", err)
		}
	})
	t.Run("two_stage_rejected", func(t *testing.T) {
		p := sampleThreeStagePlan()
		p.TotalLayers = 20
		p.Stages = []StageNode{p.Stages[0], {StageIndex: 1, Role: RoleTail, PeerID: "peer-tail", StartLayer: 10, EndLayer: 20, MemoryBudgetBytes: 8 << 30}}
		p.Edges = []TransferEdge{
			{FromPeerID: "peer-head", ToPeerID: "peer-tail", Kind: EdgeActivation, ActivationBytes: 4096},
			{FromPeerID: "peer-tail", ToPeerID: "peer-head", Kind: EdgeTokenReturn, TokenReturnBytes: 64},
		}
		if _, err := ValidatePlan(p, DefaultPlanPolicy()); !errors.Is(err, ErrInvalidPlan) {
			t.Fatalf("want ErrInvalidPlan, got %v", err)
		}
	})
	t.Run("layer_gap_rejected", func(t *testing.T) {
		p := sampleThreeStagePlan()
		p.Stages[1].StartLayer = 11
		if _, err := ValidatePlan(p, DefaultPlanPolicy()); !errors.Is(err, ErrLayerCoverage) {
			t.Fatalf("want ErrLayerCoverage, got %v", err)
		}
	})
	t.Run("duplicate_peer_rejected", func(t *testing.T) {
		p := sampleThreeStagePlan()
		p.Stages[2].PeerID = "peer-head"
		if _, err := ValidatePlan(p, DefaultPlanPolicy()); !errors.Is(err, ErrDuplicatePeer) {
			t.Fatalf("want ErrDuplicatePeer, got %v", err)
		}
	})
	t.Run("missing_token_return_rejected", func(t *testing.T) {
		p := sampleThreeStagePlan()
		p.Edges = append(p.Edges[:2], p.Edges[3:]...)
		if _, err := ValidatePlan(p, DefaultPlanPolicy()); !errors.Is(err, ErrInvalidEdge) {
			t.Fatalf("want ErrInvalidEdge, got %v", err)
		}
	})
	t.Run("bad_digest_rejected", func(t *testing.T) {
		p := sampleThreeStagePlan()
		p.ModelSHA256 = "not-hex"
		if _, err := ValidatePlan(p, DefaultPlanPolicy()); !errors.Is(err, ErrInvalidDigest) {
			t.Fatalf("want ErrInvalidDigest, got %v", err)
		}
	})
}

func TestRescheduleMachineFaultsAndEpochFencing(t *testing.T) {
	plan := sampleThreeStagePlan()
	pol := ReschedulePolicy{MaxRetries: 2, LeaseTTLMS: 10_000, MaxTransitions: 64}
	m, err := NewRescheduleMachine(plan, 1_000, pol)
	if err != nil {
		t.Fatalf("NewRescheduleMachine failed: %v", err)
	}

	// Kill head -> stale commit rejected -> reschedule -> reassign -> commit succeeds.
	ev, err := m.InjectFault(0, FaultKillHead, 2_000, "head process killed")
	if err != nil || ev.ToState != LeaseCancelled {
		t.Fatalf("unexpected kill head event: %+v err=%v", ev, err)
	}
	if _, err := m.CommitStage(0, "peer-head", 1, 2_100); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected cancelled stage commit refusal, got %v", err)
	}
	if _, err := m.BeginReschedule(0, 2_200); err != nil {
		t.Fatalf("BeginReschedule failed: %v", err)
	}
	// Duplicate busy peer rejected.
	if _, err := m.ReassignStage(0, "peer-mid", 2_300); !errors.Is(err, ErrDuplicatePeer) {
		t.Fatalf("want ErrDuplicatePeer, got %v", err)
	}
	reassigned, err := m.ReassignStage(0, "peer-head-2", 2_400)
	if err != nil || reassigned.Epoch != 2 || reassigned.State != LeaseReassigned {
		t.Fatalf("unexpected reassignment: %+v err=%v", reassigned, err)
	}
	// Old epoch rejected after reassignment.
	if _, err := m.CommitStage(0, "peer-head", 1, 2_500); !errors.Is(err, ErrStaleEpoch) {
		t.Fatalf("want ErrStaleEpoch, got %v", err)
	}
	if _, err := m.CommitStage(0, "peer-head-2", 2, 2_600); err != nil {
		t.Fatalf("expected valid commit on epoch 2, got %v", err)
	}

	// Kill gateway blocks commits and reschedules until restored.
	if _, err := m.InjectFault(-1, FaultKillGateway, 3_000, "gateway reboot"); err != nil {
		t.Fatalf("kill gateway failed: %v", err)
	}
	if !m.GatewayDown() {
		t.Fatal("expected GatewayDown=true")
	}
	if _, err := m.CommitStage(1, "peer-mid", 1, 3_100); !errors.Is(err, ErrGatewayUnavailable) {
		t.Fatalf("want ErrGatewayUnavailable, got %v", err)
	}
	if err := m.RestoreGateway(3_500, "gateway recovered"); err != nil {
		t.Fatalf("restore gateway failed: %v", err)
	}

	// Kill link on tail twice exhausts retries (MaxRetries=2).
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := m.InjectFault(2, FaultKillLink, int64(4_000+attempt*1_000), "link cut"); err != nil {
			t.Fatalf("attempt %d kill link failed: %v", attempt, err)
		}
		if _, err := m.BeginReschedule(2, int64(4_100+attempt*1_000)); err != nil {
			t.Fatalf("attempt %d reschedule failed: %v", attempt, err)
		}
		if _, err := m.ReassignStage(2, "peer-tail-alt", int64(4_200+attempt*1_000)); err != nil {
			t.Fatalf("attempt %d reassign failed: %v", attempt, err)
		}
	}
	if _, err := m.InjectFault(2, FaultKillTail, 7_000, "third failure"); err != nil {
		t.Fatalf("third fault failed: %v", err)
	}
	if _, err := m.BeginReschedule(2, 7_100); !errors.Is(err, ErrRetryExhausted) {
		t.Fatalf("want ErrRetryExhausted, got %v", err)
	}

	// AdvanceTime expires middle stage lease at IssuedAtMS+LeaseTTLMS (11_000).
	expired, err := m.AdvanceTime(11_000)
	if err != nil || expired != 1 {
		t.Fatalf("expected 1 expired lease, got %d err=%v", expired, err)
	}
	snap, _ := m.LeaseSnapshot(1)
	if snap.State != LeaseExpired {
		t.Fatalf("expected LeaseExpired, got %s", snap.State)
	}
	if _, err := m.CommitStage(1, "peer-mid", 1, 11_100); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expected expired commit rejected, got %v", err)
	}

	// Monotonic clock check.
	if _, err := m.AdvanceTime(10_000); !errors.Is(err, ErrNonMonotonicTime) {
		t.Fatalf("want ErrNonMonotonicTime, got %v", err)
	}
	if len(m.History()) == 0 {
		t.Fatal("expected non-empty transition history")
	}
}

func TestEvaluateParity(t *testing.T) {
	provBase := RuntimeProvenance{
		ModelName:       "qwen-test-3b",
		ModelSHA256:     sampleModelDigest(),
		RuntimeVersion:  "runtime-1.4.0",
		CompilerVersion: "gcc-14.2",
		Backend:         "cpu",
		DType:           "fp32",
	}
	provDist := provBase
	provDist.Backend = "vulkan"

	rec := ParityRecord{
		PlanID:            "plan-3stage-01",
		Baseline:          provBase,
		Distributed:       provDist,
		BaselineTokens:    []int32{1, 2, 3, 4},
		DistributedTokens: []int32{1, 2, 3, 4},
		BaselineLogits:    []float64{1.0, -0.5, 0.25, 2.0},
		DistributedLogits: []float64{1.0001, -0.4999, 0.25005, 1.9999},
		Tolerance:         DefaultParityTolerance(),
		MeasuredAtMS:      5_000,
	}
	res, err := EvaluateParity(rec)
	if err != nil {
		t.Fatalf("expected parity pass, got %v", err)
	}
	if !res.WithinTolerance || !res.ExactTokens || len(res.Digest) != 64 {
		t.Fatalf("unexpected parity result: %+v", res)
	}
	if res.LInf > 0.00011 || res.L1 > 0.0004 {
		t.Fatalf("unexpected L1/LInf: L1=%g LInf=%g", res.L1, res.LInf)
	}

	// Exceed Linf tolerance.
	bad := rec
	bad.DistributedLogits = []float64{1.0, -0.5, 0.25, 2.5}
	badRes, err := EvaluateParity(bad)
	if !errors.Is(err, ErrToleranceExceeded) || badRes.WithinTolerance {
		t.Fatalf("expected ErrToleranceExceeded, got res=%+v err=%v", badRes, err)
	}

	// Reject NaN.
	nanRec := rec
	nanRec.DistributedLogits = []float64{math.NaN(), -0.5, 0.25, 2.0}
	if _, err := EvaluateParity(nanRec); !errors.Is(err, ErrInvalidParity) {
		t.Fatalf("expected ErrInvalidParity for NaN, got %v", err)
	}

	// Reject mismatched model SHA-256.
	mmRec := rec
	mmRec.Distributed.ModelSHA256 = strings.Repeat("cd", 32)
	if _, err := EvaluateParity(mmRec); !errors.Is(err, ErrInvalidProvenance) {
		t.Fatalf("expected ErrInvalidProvenance, got %v", err)
	}
}
