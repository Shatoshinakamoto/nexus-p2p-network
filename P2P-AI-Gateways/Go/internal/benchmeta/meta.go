// =============================================================================
// File: P2P-AI-Gateways/Go/internal/benchmeta/meta.go
// Purpose: Rubric & statistical meta-metric separation (U41 / RUBRIC-05).
//          Prevents judge calibration error (MAE), retrieval MRR, or Multi-Rater
//          Agreement from ever being averaged into a candidate model's task score.
// Security:
//   - CWE-20 (input validation): rejects negative/out-of-range micro-scores and
//     zero-denominator inputs fail-closed.
//   - NIST AU-10 (honest deterministic scoring): integer micro-units only (no
//     float drift across platforms).
// =============================================================================

package benchmeta

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// MicroScale represents 1.0 in fixed-point integer micro-units.
	MicroScale int64 = 1_000_000
	// CalMinItems matches nexus-bench CAL_MIN_ITEMS (NBS-13).
	CalMinItems int64 = 10
	// CalMaxMAEMicro matches nexus-bench CAL_MAX_MAE_MICRO (0.15 of rubric scale).
	CalMaxMAEMicro int64 = 150_000
	// MinAgreementMicro is the floor for cross-family Multi-Rater Agreement (0.60).
	MinAgreementMicro int64 = 600_000
)

// ErrInvalidMetric is returned when inputs violate bounds or invariants.
var ErrInvalidMetric = errors.New("benchmeta: invalid metric")

// MetricKind distinguishes candidate task metrics from grader/retrieval meta-metrics.
type MetricKind string

const (
	KindTaskScore           MetricKind = "task_score"
	KindJudgeMAE            MetricKind = "judge_mae"
	KindRegressionMAE       MetricKind = "mae_regression"
	KindRetrievalMRR        MetricKind = "retrieval_mrr"
	KindMultiRaterAgreement MetricKind = "multi_rater_agreement"
)

// AliasWarning returns a user-facing clarification for common typos/ambiguous labels.
func AliasWarning(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "MEA":
		return "MEA is treated as a typo for MAE (Mean Absolute Error): use judge_mae for judge calibration or mae_regression for numeric prediction tasks, never general text accuracy."
	case "MRA":
		return "MRA is ambiguous: use retrieval_mrr (Mean Reciprocal Rank) for RAG/search suites or multi_rater_agreement for cross-family judge calibration."
	default:
		return ""
	}
}

// CalibrationInput holds fixed-point judge calibration observations.
type CalibrationInput struct {
	Items          int64
	MAEMicro       int64
	AgreementMicro int64
}

// ComputeJudgeWeight computes the deterministic calibration trust multiplier w_judge in [0, 1_000_000].
// Uncalibrated judges (too few items, MAE > 0.15, or agreement < 0.60) strictly return 0.
func ComputeJudgeWeight(in CalibrationInput) (int64, error) {
	if in.Items < 0 || in.MAEMicro < 0 || in.AgreementMicro < 0 || in.AgreementMicro > MicroScale {
		return 0, fmt.Errorf("%w: calibration values out of range", ErrInvalidMetric)
	}
	if in.Items < CalMinItems || in.MAEMicro > CalMaxMAEMicro || in.AgreementMicro < MinAgreementMicro {
		return 0, nil
	}
	// Linear decay from 1.0 at MAE=0 down to 0.0 at MAE=CalMaxMAEMicro (integer arithmetic, no floats).
	return MicroScale - (in.MAEMicro*MicroScale)/CalMaxMAEMicro, nil
}

// ScoreSummary carries separate candidate task scores and grader/retrieval meta-metrics.
type ScoreSummary struct {
	TaskScoreMicro        int64
	HasTaskScore          bool
	JudgeMAEMicro         int64
	HasJudgeMAE           bool
	JudgeWeightMicro      int64
	AgreementMicro        int64
	HasAgreement          bool
	RetrievalMRRMicro     int64
	HasRetrievalMRR       bool
	RegressionMAEMicro    int64
	HasRegressionMAE      bool
	MultiRaterSampleCount int64
}

// Badge is one strictly separated labeled metric badge for API/UI display.
type Badge struct {
	Kind      MetricKind `json:"kind"`
	Label     string     `json:"label"`
	ValueText string     `json:"value_text"`
	Role      string     `json:"role"`
}

// BuildDisplayBadges formats task scores and meta-metrics into distinct badges so UI layers
// never combine candidate performance with judge error or retrieval ranking error.
func BuildDisplayBadges(s ScoreSummary) ([]Badge, error) {
	if s.HasTaskScore && (s.TaskScoreMicro < 0 || s.TaskScoreMicro > MicroScale) {
		return nil, fmt.Errorf("%w: task_score out of [0, 1_000_000]", ErrInvalidMetric)
	}
	if s.HasJudgeMAE && s.JudgeMAEMicro < 0 {
		return nil, fmt.Errorf("%w: judge_mae negative", ErrInvalidMetric)
	}
	if s.HasAgreement && (s.AgreementMicro < 0 || s.AgreementMicro > MicroScale) {
		return nil, fmt.Errorf("%w: multi_rater_agreement out of [0, 1_000_000]", ErrInvalidMetric)
	}
	if s.HasRetrievalMRR && (s.RetrievalMRRMicro < 0 || s.RetrievalMRRMicro > MicroScale) {
		return nil, fmt.Errorf("%w: retrieval_mrr out of [0, 1_000_000]", ErrInvalidMetric)
	}
	if s.HasRegressionMAE && s.RegressionMAEMicro < 0 {
		return nil, fmt.Errorf("%w: mae_regression negative", ErrInvalidMetric)
	}

	out := make([]Badge, 0, 5)
	if s.HasTaskScore {
		out = append(out, Badge{
			Kind:      KindTaskScore,
			Label:     "Task Score",
			ValueText: formatMicro(s.TaskScoreMicro),
			Role:      "candidate",
		})
	}
	if s.HasRetrievalMRR {
		out = append(out, Badge{
			Kind:      KindRetrievalMRR,
			Label:     "Retrieval MRR",
			ValueText: formatMicro(s.RetrievalMRRMicro),
			Role:      "retrieval",
		})
	}
	if s.HasRegressionMAE {
		out = append(out, Badge{
			Kind:      KindRegressionMAE,
			Label:     "Regression MAE",
			ValueText: formatMicro(s.RegressionMAEMicro),
			Role:      "numeric_task",
		})
	}
	if s.HasJudgeMAE {
		out = append(out, Badge{
			Kind:      KindJudgeMAE,
			Label:     "Judge MAE (grader)",
			ValueText: fmt.Sprintf("%s (w=%s)", formatMicro(s.JudgeMAEMicro), formatMicro(s.JudgeWeightMicro)),
			Role:      "meta_grader",
		})
	}
	if s.HasAgreement {
		out = append(out, Badge{
			Kind:      KindMultiRaterAgreement,
			Label:     "Multi-Rater Agreement",
			ValueText: fmt.Sprintf("%s (n=%d)", formatMicro(s.AgreementMicro), s.MultiRaterSampleCount),
			Role:      "meta_grader",
		})
	}
	return out, nil
}

func formatMicro(v int64) string {
	whole := v / MicroScale
	frac := (v % MicroScale) / 1000
	if frac < 0 {
		frac = -frac
	}
	return fmt.Sprintf("%d.%03d", whole, frac)
}
