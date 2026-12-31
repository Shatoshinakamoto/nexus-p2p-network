package rsmath

import (
	"math"
	"testing"
)

func TestBlackHoleV2Math(t *testing.T) {
	p, err := EstimateRSStorage(1188, 5_125_000, 8, 4, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(p.RSNetworkGB-1782) > 1e-6 || math.Abs(p.RSGBPerPeer-1.782) > 1e-6 || p.ReductionVsMonolithic < 2800 {
		t.Fatalf("unexpected RS plan: %+v", p)
	}
	r, err := EvaluateRoofline(50000, 360, 2, 2.2)
	if err != nil || r.Bottleneck != "memory_bandwidth" || r.DecodeTokSCeiling < 160 {
		t.Fatalf("unexpected roofline: %+v %v", r, err)
	}
	jpt, err := EnergyPerToken(1.2, 280, 60)
	if err != nil || math.Abs(jpt-5.6) > 1e-6 {
		t.Fatalf("unexpected J/tok: %v %v", jpt, err)
	}
	if _, err := EstimateRSStorage(10, 100, 0, 4, 10); err == nil {
		t.Fatal("expected error for data_shards=0")
	}
}
