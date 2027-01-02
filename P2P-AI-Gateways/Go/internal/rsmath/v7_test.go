package rsmath

import (
	"math"
	"testing"
)

func TestDoryLoopScaling(t *testing.T) {
	m1, err := DoryLoopComputeMultiplier(1, 3.7, 1.5)
	if err != nil || m1 != 1.0 {
		t.Fatalf("expected 1.0, got %v err=%v", m1, err)
	}
	m4, err := DoryLoopComputeMultiplier(4, 3.7, 1.5)
	if err != nil || math.Abs(m4-(8.2/3.7)) > 1e-9 {
		t.Fatalf("expected 8.2/3.7, got %v err=%v", m4, err)
	}
	scaled, err := ScaleUnitCostForLoop(0.167, 4, 3.7, 1.5)
	if err != nil || scaled <= 0.36 || scaled >= 0.38 {
		t.Fatalf("unexpected scaled cost: %v err=%v", scaled, err)
	}
	if _, err := DoryLoopComputeMultiplier(0, 3.7, 1.5); err == nil {
		t.Fatal("expected error for loopCount=0")
	}
}

func TestCheckAdditiveRoofline(t *testing.T) {
	res, err := CheckAdditiveRoofline(AdditiveRooflineInput{
		FLOPsActiveGFLOPs: 40,
		PeakGFLOPs:        50000,
		BytesHotGB:        1.8,
		BWVRAMGBs:         360,
		BytesWarmGB:       0.4,
		BWRAMGBs:          40,
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if res.Bottleneck != "memory_hierarchy" || math.Abs(res.TokPerSecCeil-(1.0/0.015)) > 1e-6 {
		t.Fatalf("unexpected roofline: %+v", res)
	}
	if _, err := CheckAdditiveRoofline(AdditiveRooflineInput{PeakGFLOPs: 100, BytesColdGB: 1, BWNVMeGBs: 0}); err == nil {
		t.Fatal("expected error when active tier bandwidth is 0")
	}
}

func TestSolveQuotaLending(t *testing.T) {
	res, err := SolveQuotaLending(100, []float64{50, 50}, []float64{10, 60}, []float64{50, 0})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if res.LentPool != 20 || res.Borrowed != 10 || res.BorrowAvailable != 10 || res.SaturationMode != "strict" {
		t.Fatalf("unexpected quota lending: %+v", res)
	}
	gen, err := SolveQuotaLending(100, []float64{50, 50}, []float64{10, 10}, []float64{100, 100})
	if err != nil || gen.SaturationMode != "generous" {
		t.Fatalf("expected generous mode: %+v err=%v", gen, err)
	}
	if _, err := SolveQuotaLending(100, []float64{60, 60}, []float64{0, 0}, []float64{0, 0}); err == nil {
		t.Fatal("expected error when weights sum > 100")
	}
}
