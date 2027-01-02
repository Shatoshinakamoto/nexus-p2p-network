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

func TestBlackHoleV5Math(t *testing.T) {
	// HorizonKV intensity jump: 4.4B active Q4 (2.2 GB) + 25 GB raw vs 0.052 GB hot KV.
	iRaw, err := BatchKVIntensity(4.4, 0.5, 1, 25.0)
	if err != nil || iRaw < 0.30 || iRaw > 0.35 {
		t.Fatalf("unexpected raw I(1,1M): %v %v", iRaw, err)
	}
	iHot, err := BatchKVIntensity(4.4, 0.5, 1, 0.052)
	if err != nil || iHot < 3.85 || iHot > 3.95 {
		t.Fatalf("unexpected hot I(1,1M): %v %v", iHot, err)
	}
	iBatch, err := BatchKVIntensity(4.4, 0.5, 16, 0.052)
	if err != nil || iBatch < 46.0 || iBatch > 47.0 {
		t.Fatalf("unexpected hot I(16,1M): %v %v", iBatch, err)
	}

	// MTTDL: 20d permanent failure fails; 180d with grace timer passes.
	bad, err := EstimateMTTDL(8, 4, 20, 1, 1000)
	if err != nil || bad.ModelMTTDLDays >= 1.0 || bad.MeetsYearFloor {
		t.Fatalf("expected catastrophic loss for 20d MTTF: %+v %v", bad, err)
	}
	good, err := EstimateMTTDL(8, 4, 180, 1, 1000)
	if err != nil || good.ModelMTTDLYears < 120 || good.ModelMTTDLYears > 140 || !good.MeetsYearFloor {
		t.Fatalf("unexpected 180d MTTDL: %+v %v", good, err)
	}

	// Stock vs flow separation with P2PB1 32 B/chunk, lazy repair alpha=4, M_origin=2.
	sf, err := EstimateStockFlow(510, 1000, 8, 4, 2, 4, 32, 0.05, 4.0, 1500, 0.0001, 30, 365, 106)
	if err != nil {
		t.Fatal(err)
	}
	if sf.OriginStorageGB != 1020 || !sf.IsNetStockWin || math.Abs(sf.DailyRepairGB-153.0) > 1e-6 {
		t.Fatalf("unexpected stock/flow budget: %+v", sf)
	}
	if sf.BoundedLedgerGB > 3.01 {
		t.Fatalf("expected 30d epoch-bounded ledger <= 3.0 GB, got %v", sf.BoundedLedgerGB)
	}
	if _, err := EstimateMTTDL(8, 0, 180, 1, 10); err == nil {
		t.Fatal("expected error for parity_shards=0")
	}
}

func TestFairEconomicsV6(t *testing.T) {
	cB1, err := ComputeUnitCostPer1M(0, 26280, 400, 1.0, 0.15, 100, 1.0, 0, 0, 0, 0)
	if err != nil || math.Abs(cB1-1.0/6.0) > 1e-4 {
		t.Fatalf("unexpected B=1 cost: %v %v", cB1, err)
	}
	cB16, err := ComputeUnitCostPer1M(1600, 26280, 400, 1.0, 0.15, 800, 0.75, 0, 0, 0, 0)
	if err != nil || cB16 < 0.055 || cB16 > 0.057 {
		t.Fatalf("unexpected B=16 cost: %v %v", cB16, err)
	}
	ok, err := CheckFairCorridor(0.25, 0.35, 0.05, 1.0, true, true, true)
	if err != nil || !ok.InViableCorridor || len(ok.Violations) != 0 {
		t.Fatalf("expected viable corridor: %+v %v", ok, err)
	}
	bad, err := CheckFairCorridor(0.25, 5.0, 0.50, 3.0, false, false, false)
	if err != nil || bad.InViableCorridor || len(bad.Violations) < 6 {
		t.Fatalf("expected >= 6 violations: %+v %v", bad, err)
	}
	hhi, status, err := ConcentrationHHI([]float64{60, 10, 10, 10, 10})
	if err != nil || math.Abs(hhi-0.4) > 1e-9 || status != "critical_concentration" {
		t.Fatalf("unexpected HHI: %v %s %v", hhi, status, err)
	}
}
