package wanaware

import (
	"errors"
	"math"
	"testing"
)

func TestEvaluateRejectsUnmeasuredStaleAndCrossWAN(t *testing.T) {
	budget := DefaultBudget()

	// Unmeasured link fails closed.
	adm := Evaluate(LinkSample{PeerID: "peer-1", Tier: TierLAN, Measured: false}, budget)
	if adm.Admitted || adm.Reason != "unmeasured_link" {
		t.Fatalf("unmeasured: got %+v", adm)
	}

	// Stale telemetry fails closed.
	adm = Evaluate(LinkSample{
		PeerID:         "peer-1",
		Tier:           TierLAN,
		Measured:       true,
		SampleAgeSec:   301,
		RTTMS:          2,
		JitterMS:       0.5,
		PacketLossPct:  0,
		ThroughputMbps: 1000,
	}, budget)
	if adm.Admitted || adm.Reason != "stale_telemetry" {
		t.Fatalf("stale: got %+v", adm)
	}

	// Non-finite metrics fail closed.
	adm = Evaluate(LinkSample{
		PeerID:         "peer-1",
		Tier:           TierLAN,
		Measured:       true,
		RTTMS:          math.NaN(),
		ThroughputMbps: 1000,
	}, budget)
	if adm.Admitted || adm.Reason != "invalid_metrics" {
		t.Fatalf("NaN RTT: got %+v", adm)
	}

	// Cross-WAN rejected by default even if fast.
	wanGood := LinkSample{
		PeerID:         "wan-fast",
		Tier:           TierWAN,
		Measured:       true,
		SampleAgeSec:   5,
		RTTMS:          20,
		JitterMS:       2,
		PacketLossPct:  0.1,
		ThroughputMbps: 200,
	}
	adm = Evaluate(wanGood, budget)
	if adm.Admitted || adm.Reason != "wan_split_disabled" {
		t.Fatalf("default WAN: got %+v", adm)
	}

	// When opted in, fast WAN is admitted while slow/lossy WAN is still rejected.
	budgetWAN := budget
	budgetWAN.AllowCrossWANSplit = true
	if adm := Evaluate(wanGood, budgetWAN); !adm.Admitted || adm.Reason != "ok" {
		t.Fatalf("opted-in fast WAN: got %+v", adm)
	}
	wanLossy := wanGood
	wanLossy.PeerID = "wan-lossy"
	wanLossy.PacketLossPct = 2.0
	if adm := Evaluate(wanLossy, budgetWAN); adm.Admitted || adm.Reason != "loss_too_high" {
		t.Fatalf("lossy WAN: got %+v", adm)
	}
	wanSlowRTT := wanGood
	wanSlowRTT.PeerID = "wan-slow-rtt"
	wanSlowRTT.RTTMS = 95
	if adm := Evaluate(wanSlowRTT, budgetWAN); adm.Admitted || adm.Reason != "rtt_too_high" {
		t.Fatalf("high RTT WAN: got %+v", adm)
	}
	wanJittery := wanGood
	wanJittery.PeerID = "wan-jitter"
	wanJittery.JitterMS = 15
	if adm := Evaluate(wanJittery, budgetWAN); adm.Admitted || adm.Reason != "jitter_too_high" {
		t.Fatalf("high jitter WAN: got %+v", adm)
	}
}

func TestWireBudgetAndOverflow(t *testing.T) {
	budget := DefaultBudget()
	budget.ActivationBytes = 1 << 20 // 1 MiB
	budget.TokensPerRequest = 200
	budget.MaxWireBytesPerRequest = 128 << 20 // 128 MiB

	lan := LinkSample{
		PeerID:         "lan-1",
		Tier:           TierLAN,
		Measured:       true,
		RTTMS:          1,
		JitterMS:       0.2,
		PacketLossPct:  0,
		ThroughputMbps: 1000,
	}
	// Uncompressed 200 MiB > 128 MiB cap.
	if adm := Evaluate(lan, budget); adm.Admitted || adm.Reason != "wire_budget_exceeded" {
		t.Fatalf("uncompressed wire budget: got %+v", adm)
	}
	// With 2x compression, 100 MiB <= 128 MiB cap.
	budget.CompressionRatio = 2.0
	adm := Evaluate(lan, budget)
	if !adm.Admitted || adm.WireActivationBytes != (512<<10) || adm.RequestWireBytes != (100<<20) {
		t.Fatalf("compressed wire budget: got %+v", adm)
	}

	// Huge multiplication overflows int64 safely.
	budgetOverflow := DefaultBudget()
	budgetOverflow.ActivationBytes = math.MaxInt64 / 2
	budgetOverflow.TokensPerRequest = 8
	if adm := Evaluate(lan, budgetOverflow); adm.Admitted || adm.Reason != "wire_budget_exceeded" {
		t.Fatalf("overflow wire budget: got %+v", adm)
	}
}

func TestSelectPlacementPrefersLocalThenLANThenWAN(t *testing.T) {
	budget := DefaultBudget()
	budget.AllowCrossWANSplit = true

	candidates := []LinkSample{
		{
			PeerID:         "wan-1",
			Tier:           TierWAN,
			Measured:       true,
			RTTMS:          5,
			JitterMS:       0.5,
			PacketLossPct:  0,
			ThroughputMbps: 10000, // Even faster nominal throughput than local
		},
		{
			PeerID:         "lan-slow",
			Tier:           TierLAN,
			Measured:       true,
			RTTMS:          3,
			JitterMS:       1,
			PacketLossPct:  0,
			ThroughputMbps: 500,
		},
		{
			PeerID:         "local-1",
			Tier:           TierLocal,
			Measured:       true,
			RTTMS:          0.2,
			JitterMS:       0.1,
			PacketLossPct:  0,
			ThroughputMbps: 1000,
		},
		{
			PeerID:   "bad-unmeasured",
			Tier:     TierLocal,
			Measured: false,
		},
	}

	ranked, err := SelectPlacement(candidates, budget)
	if err != nil {
		t.Fatalf("SelectPlacement failed: %v", err)
	}
	if len(ranked) != 4 {
		t.Fatalf("got %d entries, want 4", len(ranked))
	}
	if ranked[0].PeerID != "local-1" || ranked[1].PeerID != "lan-slow" || ranked[2].PeerID != "wan-1" {
		t.Fatalf("unexpected tier order: %s, %s, %s", ranked[0].PeerID, ranked[1].PeerID, ranked[2].PeerID)
	}
	if ranked[3].Admitted || ranked[3].PeerID != "bad-unmeasured" {
		t.Fatalf("unexpected rejected tail: %+v", ranked[3])
	}

	best, err := PickBest(candidates, budget)
	if err != nil || best.PeerID != "local-1" {
		t.Fatalf("PickBest: got %+v err=%v", best, err)
	}

	// PickBest with no viable candidates returns ErrNoViablePlacement.
	if _, err := PickBest([]LinkSample{{PeerID: "u", Tier: TierLAN, Measured: false}}, budget); !errors.Is(err, ErrNoViablePlacement) {
		t.Fatalf("no viable: got %v", err)
	}

	// Too many candidates fails closed.
	tooMany := make([]LinkSample, MaxCandidates+1)
	if _, err := SelectPlacement(tooMany, budget); !errors.Is(err, ErrTooManyCandidates) {
		t.Fatalf("too many: got %v", err)
	}
}
