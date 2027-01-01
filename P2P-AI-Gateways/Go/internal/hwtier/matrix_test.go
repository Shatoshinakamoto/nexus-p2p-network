package hwtier

import (
	"math"
	"testing"
)

func TestEvaluatePlacement(t *testing.T) {
	rej, err := EvaluatePlacement(PlacementRequest{
		PUClass: "gpu", RAMTier: "ddr5", StorageTier: "hdd", StreamMoE: true, ComputeMS: 10, FetchMS: 500,
	})
	if err != nil || rej.Allowed {
		t.Fatalf("expected HDD MoE streaming rejected, got %+v err=%v", rej, err)
	}
	ok, err := EvaluatePlacement(PlacementRequest{
		PUClass: "gpu", RAMTier: "hbm3e", StorageTier: "nvme_gen4", StreamMoE: true, LoopK: 2, UnloadAfterTick: true, ComputeMS: 10, FetchMS: 10,
	})
	if err != nil || !ok.Allowed || ok.PoolTag != "loop-k-2" || ok.MobiusAbsGamma != 0 {
		t.Fatalf("unexpected ok decision %+v err=%v", ok, err)
	}
	// Extreme finite floats must normalize without overflowing z = fetch/compute to NaN (HWOPT-03).
	ext, err := EvaluatePlacement(PlacementRequest{
		PUClass: "gpu", RAMTier: "hbm3e", StorageTier: "nvme_gen4", ComputeMS: 1e-300, FetchMS: 1e300,
	})
	if err != nil || math.IsNaN(ext.MobiusGamma) || math.IsInf(ext.MobiusGamma, 0) || ext.MobiusGamma != 1.0 {
		t.Fatalf("expected finite gamma=1.0 on extreme ratio, got %+v err=%v", ext, err)
	}
	if _, err := EvaluatePlacement(PlacementRequest{PUClass: "warp", RAMTier: "ddr5", StorageTier: "nvme_gen4", ComputeMS: 1}); err == nil {
		t.Fatal("expected unknown pu_class rejected")
	}
}
