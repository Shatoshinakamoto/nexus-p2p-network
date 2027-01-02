package littlebit

import (
	"errors"
	"testing"
)

func TestEstimateBudgetAndResearchGate(t *testing.T) {
	res, err := EstimateBudget(EstimateRequest{
		ParamsBillions: 70,
		TargetBPW:      0.1,
		OverheadPct:    10,
		ForProduction:  false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.ResearchOnlySub1Bit {
		t.Fatal("expected ResearchOnlySub1Bit=true")
	}
	if res.TargetDecimalGB <= 0 || res.TargetDecimalGB >= 2.0 {
		t.Fatalf("expected ~0.96 GB theoretical for 70B @ 0.1 bpw +10%%, got %.3f", res.TargetDecimalGB)
	}
	if res.CompressionRatioFP16 < 100 {
		t.Fatalf("expected >100x ratio vs fp16, got %.3f", res.CompressionRatioFP16)
	}
	if _, err := EstimateBudget(EstimateRequest{ParamsBillions: 70, TargetBPW: 0.1, ForProduction: true}); !errors.Is(err, ErrResearchOnlyBlocked) {
		t.Fatalf("expected ErrResearchOnlyBlocked, got %v", err)
	}
	if _, err := EstimateBudget(EstimateRequest{ParamsBillions: -1, TargetBPW: 4}); err == nil {
		t.Fatal("expected invalid params error")
	}
}
