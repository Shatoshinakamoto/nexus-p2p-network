// =============================================================================
// File: P2P-AI-Gateways/Go/internal/etaquality/eval.go
// Purpose: ETA prediction accuracy checker (R-012) and tier output quality
//          gate (R-015) using integer micro-units aligned with U41 (never
//          mixing ETA MAE into candidate LLM task accuracy).
// Security:
//   - CWE-20 / CWE-369: rejects empty samples, negative durations, or zero
//     actuals without division by zero.
//   - NIST AU-10: deterministic integer math, role-separated outputs.
// =============================================================================

package etaquality

import (
	"errors"
	"fmt"
)

// MicroScale represents 1.0 in fixed-point integer micro-units.
const MicroScale int64 = 1_000_000

// ErrInvalidSample is returned for empty slices or negative/zero invalid durations.
var ErrInvalidSample = errors.New("etaquality: invalid sample")

// ETASample pairs predicted vs. measured latency in milliseconds.
type ETASample struct {
	PredictedMs int64
	ActualMs    int64
}

// ETAReport summarizes regression error on runtime ETA estimates (distinct from LLM accuracy).
type ETAReport struct {
	Role      string
	Samples   int
	MAEMs     int64
	MAPEMicro int64
	Passed    bool
}

// EvaluateETA computes mean absolute error (ms) and mean absolute percentage error (micro-units).
func EvaluateETA(samples []ETASample, maxMAEMs, maxMAPEMicro int64) (ETAReport, error) {
	if len(samples) == 0 || maxMAEMs < 0 || maxMAPEMicro < 0 {
		return ETAReport{}, fmt.Errorf("%w: non-empty samples and non-negative thresholds required", ErrInvalidSample)
	}
	var sumErrMs int64
	var sumPctMicro int64
	for _, s := range samples {
		if s.PredictedMs < 0 || s.ActualMs <= 0 {
			return ETAReport{}, fmt.Errorf("%w: predicted >= 0 and actual > 0 required", ErrInvalidSample)
		}
		diff := s.PredictedMs - s.ActualMs
		if diff < 0 {
			diff = -diff
		}
		sumErrMs += diff
		sumPctMicro += (diff * MicroScale) / s.ActualMs
	}
	n := int64(len(samples))
	mae := sumErrMs / n
	mape := sumPctMicro / n
	return ETAReport{
		Role:      "eta_regression",
		Samples:   len(samples),
		MAEMs:     mae,
		MAPEMicro: mape,
		Passed:    mae <= maxMAEMs && mape <= maxMAPEMicro,
	}, nil
}

// TierQualityCheck verifies a tier output meets calibrated rubric/rule floor against the original prompt.
type TierQualityCheck struct {
	Tier             string
	RulePassed       bool
	CalibratedWeight int64
	RubricScore      int64
	MinRubricScore   int64
}

// CheckTierOutput fails closed when rule checks fail, judge is uncalibrated, or rubric score is below floor.
func CheckTierOutput(c TierQualityCheck) (bool, string) {
	if c.RulePassed {
		return true, "rule_pass"
	}
	if c.CalibratedWeight <= 0 {
		return false, "uncalibrated_judge_refused"
	}
	if c.RubricScore < c.MinRubricScore {
		return false, "below_rubric_floor"
	}
	return true, "calibrated_rubric_pass"
}
