package etaquality

import (
	"errors"
	"testing"
)

func TestEvaluateETAAndTierQuality(t *testing.T) {
	rep, err := EvaluateETA([]ETASample{
		{PredictedMs: 1100, ActualMs: 1000},
		{PredictedMs: 1800, ActualMs: 2000},
	}, 200, 150_000)
	if err != nil {
		t.Fatal(err)
	}
	// Errors: 100ms (10%), 200ms (10%) -> MAE=150ms, MAPE=100_000.
	if rep.Role != "eta_regression" || rep.MAEMs != 150 || rep.MAPEMicro != 100_000 || !rep.Passed {
		t.Fatalf("unexpected ETA report: %+v", rep)
	}
	if _, err := EvaluateETA([]ETASample{{PredictedMs: 10, ActualMs: 0}}, 100, 100); !errors.Is(err, ErrInvalidSample) {
		t.Fatalf("expected ErrInvalidSample for zero actual, got %v", err)
	}
	if ok, reason := CheckTierOutput(TierQualityCheck{Tier: "apex", CalibratedWeight: 0, RubricScore: 10, MinRubricScore: 7}); ok || reason != "uncalibrated_judge_refused" {
		t.Fatalf("expected uncalibrated judge refused, got ok=%v reason=%s", ok, reason)
	}
	if ok, reason := CheckTierOutput(TierQualityCheck{Tier: "apex", CalibratedWeight: 500_000, RubricScore: 8, MinRubricScore: 7}); !ok || reason != "calibrated_rubric_pass" {
		t.Fatalf("expected pass, got ok=%v reason=%s", ok, reason)
	}
}
