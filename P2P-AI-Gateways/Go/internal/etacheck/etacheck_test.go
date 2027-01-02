package etacheck

import (
	"errors"
	"math"
	"strings"
	"testing"
)

const testDigestA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const testDigestB = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

func TestTrackerBoundedResidualsAndHonestLabels(t *testing.T) {
	p := Policy{
		MaxSamples:   5,
		MaxMAEMs:     200,
		MaxP90Ms:     400,
		MaxAbsBiasMs: 100,
	}
	tr, err := NewTracker(p)
	if err != nil {
		t.Fatalf("NewTracker failed: %v", err)
	}
	// First sample should be evicted once 6th sample arrives.
	samples := []Sample{
		{RequestID: "req-1", EstimateMs: 9000, ActualMs: 100},
		{RequestID: "req-2", EstimateMs: 150, ActualMs: 100}, // +50
		{RequestID: "req-3", EstimateMs: 100, ActualMs: 100}, // 0
		{RequestID: "req-4", EstimateMs: 50, ActualMs: 100},  // -50
		{RequestID: "req-5", EstimateMs: 200, ActualMs: 100}, // +100
		{RequestID: "req-6", EstimateMs: 400, ActualMs: 100}, // +300
	}
	for _, s := range samples {
		if err := tr.Record(s); err != nil {
			t.Fatalf("Record(%s) failed: %v", s.RequestID, err)
		}
	}

	rep, err := tr.Evaluate()
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if rep.Role != RoleETARegression || rep.EstimateLabel != LabelEstimate || rep.ActualLabel != LabelActual {
		t.Fatalf("unexpected honest labels: %+v", rep)
	}
	if rep.MixesWithTaskAccuracy {
		t.Fatalf("ETA report must never mix with task accuracy")
	}
	if rep.WindowCount != 5 || rep.TotalRecorded != 6 || rep.EvictedCount != 1 {
		t.Fatalf("unexpected ring counts: %+v", rep)
	}
	// Retained abs errors sorted: [0, 50, 50, 100, 300] -> MAE=100, P90=300, Bias=(50+0-50+100+300)/5=80.
	if math.Abs(rep.MAEMs-100) > 1e-9 || math.Abs(rep.P90Ms-300) > 1e-9 || math.Abs(rep.BiasMs-80) > 1e-9 {
		t.Fatalf("unexpected metrics: %+v", rep)
	}
	if rep.BiasDirection != "overestimate" || !rep.Passed || rep.Reason != "within_bounds" {
		t.Fatalf("unexpected verdict: %+v", rep)
	}
}

func TestTrackerRejectsBadInputsAndDetectsBreach(t *testing.T) {
	if _, err := NewTracker(Policy{MaxSamples: MaxAllowedSamples + 1}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for oversized capacity, got %v", err)
	}
	tr, err := NewTracker(Policy{MaxSamples: 4, MaxMAEMs: 10, MaxP90Ms: 20, MaxAbsBiasMs: 5})
	if err != nil {
		t.Fatalf("NewTracker failed: %v", err)
	}
	if _, err := tr.Evaluate(); !errors.Is(err, ErrNoSamples) {
		t.Fatalf("expected ErrNoSamples, got %v", err)
	}
	cases := []struct {
		name string
		s    Sample
		want error
	}{
		{"bad_id", Sample{RequestID: "bad id", EstimateMs: 10, ActualMs: 10}, ErrInvalidSample},
		{"nan_est", Sample{RequestID: "r1", EstimateMs: math.NaN(), ActualMs: 10}, ErrNonFiniteValue},
		{"inf_act", Sample{RequestID: "r2", EstimateMs: 10, ActualMs: math.Inf(1)}, ErrNonFiniteValue},
		{"neg_est", Sample{RequestID: "r3", EstimateMs: -1, ActualMs: 10}, ErrInvalidSample},
		{"zero_act", Sample{RequestID: "r4", EstimateMs: 10, ActualMs: 0}, ErrInvalidSample},
		{"huge_est", Sample{RequestID: "r5", EstimateMs: MaxDurationMs + 1, ActualMs: 10}, ErrInvalidSample},
	}
	for _, tc := range cases {
		if err := tr.Record(tc.s); !errors.Is(err, tc.want) {
			t.Fatalf("%s: want %v, got %v", tc.name, tc.want, err)
		}
	}
	if err := tr.Record(Sample{RequestID: "ok-1", EstimateMs: 10, ActualMs: 100}); err != nil {
		t.Fatalf("Record failed: %v", err)
	}
	rep, err := tr.Evaluate()
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if rep.Passed || rep.BiasDirection != "underestimate" || !strings.Contains(rep.Reason, "mae_exceeded") {
		t.Fatalf("expected threshold failure, got %+v", rep)
	}
}

func TestCompareTierOutput(t *testing.T) {
	policy := DefaultComparePolicy()
	base := BaselineMetrics{
		PromptDigest:  testDigestA,
		Tier:          "baseline-large",
		RulePassRate:  0.95,
		QualityScore:  0.90,
		GroundedScore: 0.92,
		LatencyMs:     1000,
		PromptBytes:   512,
		ResponseBytes: 1024,
	}
	candOK := CandidateMetrics{
		PromptDigest:     testDigestA,
		Tier:             "fast-small",
		RulePassRate:     0.95,
		QualityScore:     0.87,
		GroundedScore:    0.90,
		LatencyMs:        400,
		PromptBytes:      512,
		ResponseBytes:    900,
		CalibratedWeight: 0.8,
	}
	cmp, err := CompareTierOutput(policy, base, candOK)
	if err != nil {
		t.Fatalf("CompareTierOutput failed: %v", err)
	}
	if !cmp.Passed || !cmp.UsedRubricGate || cmp.Role != RoleTierComparison || cmp.ByteDelta != -124 {
		t.Fatalf("unexpected pass comparison: %+v", cmp)
	}

	// Mismatched prompt digest rejected.
	badDigest := candOK
	badDigest.PromptDigest = testDigestB
	if _, err := CompareTierOutput(policy, base, badDigest); !errors.Is(err, ErrPromptMismatch) {
		t.Fatalf("expected ErrPromptMismatch, got %v", err)
	}

	// Uncalibrated judge refused when relying on rubric/quality comparison.
	uncal := candOK
	uncal.CalibratedWeight = 0.1
	if _, err := CompareTierOutput(policy, base, uncal); !errors.Is(err, ErrUncalibratedJudge) {
		t.Fatalf("expected ErrUncalibratedJudge, got %v", err)
	}

	// Rule regression fails closed even with calibrated judge.
	ruleDrop := candOK
	ruleDrop.RulePassRate = 0.80
	cmp, err = CompareTierOutput(policy, base, ruleDrop)
	if err != nil || cmp.Passed || cmp.Reason != "rule_pass_regressed" {
		t.Fatalf("expected rule_pass_regressed, got %+v err=%v", cmp, err)
	}

	// NaN rejected.
	nanCand := candOK
	nanCand.QualityScore = math.NaN()
	if _, err := CompareTierOutput(policy, base, nanCand); !errors.Is(err, ErrInvalidMetrics) {
		t.Fatalf("expected ErrInvalidMetrics for NaN, got %v", err)
	}
}
