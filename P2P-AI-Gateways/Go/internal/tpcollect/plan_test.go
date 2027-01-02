package tpcollect

import (
	"errors"
	"math"
	"testing"
)

func TestEvaluateRingCollectivesAndGates(t *testing.T) {
	// Unmeasured pipeline must never recommend tensor parallelism.
	unm, err := Evaluate(Spec{
		Op:                OpAllReduce,
		Ranks:             4,
		TensorBytes:       1 << 20,
		LinkBandwidthMbps: 10000,
		LinkRTTMS:         0.1,
		PipelineMeasured:  false,
		ComputeSavingMS:   20,
	})
	if err != nil || unm.Recommended || unm.Reason != "pipeline_not_measured" {
		t.Fatalf("expected pipeline_not_measured, got (%+v, %v)", unm, err)
	}

	// Slow WAN all-reduce overhead exceeds compute saving -> refused.
	wan, err := Evaluate(Spec{
		Op:                OpAllReduce,
		Ranks:             4,
		TensorBytes:       4 << 20,
		LinkBandwidthMbps: 100,
		LinkRTTMS:         20,
		PipelineMeasured:  true,
		PipelineStepMS:    100,
		ComputeSavingMS:   25,
	})
	if err != nil || wan.Recommended || wan.Reason != "collective_overhead_exceeds_saving" {
		t.Fatalf("slow WAN must reject TP, got (%+v, %v)", wan, err)
	}

	// Fast NVLink/LAN all-reduce beats measured pipeline baseline.
	fast, err := Evaluate(Spec{
		Op:                OpAllReduce,
		Ranks:             4,
		TensorBytes:       1 << 20,
		LinkBandwidthMbps: 25000,
		LinkRTTMS:         0.05,
		PipelineMeasured:  true,
		PipelineStepMS:    50,
		ComputeSavingMS:   15,
	})
	if err != nil || !fast.Recommended || fast.NetEstimatedMS >= 50 {
		t.Fatalf("fast link should justify TP, got (%+v, %v)", fast, err)
	}

	// Ring all-gather transfers exactly half the bytes of ring all-reduce.
	ag, err := Evaluate(Spec{
		Op:                OpAllGather,
		Ranks:             4,
		TensorBytes:       1 << 20,
		LinkBandwidthMbps: 25000,
		LinkRTTMS:         0.05,
		PipelineMeasured:  true,
		PipelineStepMS:    50,
		ComputeSavingMS:   15,
	})
	if err != nil || math.Abs(ag.BytesPerRank*2-fast.BytesPerRank) > 1e-6 {
		t.Fatalf("expected all_gather bytes == all_reduce/2, got ag=%v ar=%v err=%v", ag.BytesPerRank, fast.BytesPerRank, err)
	}

	// Invalid specs fail closed.
	for _, bad := range []Spec{
		{Op: OpAllReduce, Ranks: 1, TensorBytes: 10, LinkBandwidthMbps: 100},
		{Op: OpAllReduce, Ranks: 65, TensorBytes: 10, LinkBandwidthMbps: 100},
		{Op: Op("broadcast"), Ranks: 2, TensorBytes: 10, LinkBandwidthMbps: 100},
		{Op: OpAllReduce, Ranks: 2, TensorBytes: 10, LinkBandwidthMbps: math.NaN()},
	} {
		if _, err := Evaluate(bad); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for %+v, got %v", bad, err)
		}
	}
}
