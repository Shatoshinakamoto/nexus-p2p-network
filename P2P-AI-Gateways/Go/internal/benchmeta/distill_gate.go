// =============================================================================
// File: P2P-AI-Gateways/Go/internal/benchmeta/distill_gate.go
// Purpose: Go parity for the calibrated rubric distillation & SFT quality gate
//          (U41 / RUBRIC-04) and deterministic integer Universal Score formula
//          U = floor(1000 * Q^0.75 * B^0.25).
// Security:
//   - CWE-20: integer-only bounds checks on Q, B, scores, and calibration stats.
//   - CCR-6: CAD/blueprint rubric samples without a draft-only PE disclaimer
//     banner are capped at 3 and refused from distillation corpora.
// =============================================================================

package benchmeta

import (
	"fmt"
	"math/big"
)

const (
	// DefaultMinRubricScore is the default acceptance floor on a 1..10 rubric scale.
	DefaultMinRubricScore int64 = 7
	// DraftMissingScoreCap caps spatial-cad-blueprint-v2 outputs missing a draft-only banner.
	DraftMissingScoreCap int64 = 3
)

// DistillGateRequest describes one candidate sample evaluated for distillation/SFT.
type DistillGateRequest struct {
	RubricID       string `json:"rubric_id"`
	RawScore       int64  `json:"raw_score"`
	HasDraftBanner bool   `json:"has_draft_banner"`
	CalItems       int64  `json:"cal_items"`
	JudgeMAEMicro  int64  `json:"judge_mae_micro"`
	AgreementMicro int64  `json:"agreement_micro"`
	MinScore       int64  `json:"min_score"`
}

// DistillGateDecision reports acceptance and calibrated weight for one sample.
type DistillGateDecision struct {
	Accepted           bool   `json:"accepted"`
	EffectiveScore     int64  `json:"effective_score"`
	WJudgeMicro        int64  `json:"w_judge_micro"`
	WeightedScoreMicro int64  `json:"weighted_score_micro"`
	Reason             string `json:"reason"`
}

var knownV2Rubrics = map[string]struct{}{
	"code-patch-security-v2":            {},
	"spatial-cad-blueprint-v2":          {},
	"gamedev-asset-readiness-v2":        {},
	"grounded-citation-faithfulness-v2": {},
}

// ComputeUniversalScoreU computes floor(1000 * Q^0.75 * B^0.25) deterministically
// for Q and B in [0, 1_000_000] using exact integer arithmetic (no floats).
func ComputeUniversalScoreU(qualityMicro, benchMicro int64) (int64, error) {
	if qualityMicro < 0 || qualityMicro > MicroScale || benchMicro < 0 || benchMicro > MicroScale {
		return 0, fmt.Errorf("%w: Q/B must be in [0, 1_000_000]", ErrInvalidMetric)
	}
	if qualityMicro == 0 || benchMicro == 0 {
		return 0, nil
	}
	q := big.NewInt(qualityMicro)
	b := big.NewInt(benchMicro)
	target := new(big.Int).Mul(q, q)
	target.Mul(target, q)
	target.Mul(target, b)
	target.Div(target, big.NewInt(1_000_000_000_000))
	r := new(big.Int).Sqrt(target)
	r.Sqrt(r)
	u := r.Int64()
	if u > 1000 {
		u = 1000
	}
	return u, nil
}

// EvaluateDistillSample gates one teacher/SFT candidate sample using calibrated w_judge.
func EvaluateDistillSample(req DistillGateRequest) (DistillGateDecision, error) {
	if _, ok := knownV2Rubrics[req.RubricID]; !ok {
		return DistillGateDecision{
			Accepted: false,
			Reason:   fmt.Sprintf("unknown v2 rubric: %s", req.RubricID),
		}, nil
	}
	if req.RawScore < 1 || req.RawScore > 10 {
		return DistillGateDecision{}, fmt.Errorf("%w: raw_score must be 1..10", ErrInvalidMetric)
	}
	w, err := ComputeJudgeWeight(CalibrationInput{
		Items:          req.CalItems,
		MAEMicro:       req.JudgeMAEMicro,
		AgreementMicro: req.AgreementMicro,
	})
	if err != nil {
		return DistillGateDecision{}, err
	}
	eff := req.RawScore
	capNote := ""
	// SECURITY / SAFETY (CCR-6): CAD/blueprint outputs missing a draft-only banner cap at 3.
	if req.RubricID == "spatial-cad-blueprint-v2" && !req.HasDraftBanner && eff > DraftMissingScoreCap {
		eff = DraftMissingScoreCap
		capNote = "capped at 3: missing draft-only PE disclaimer banner"
	}
	minScore := req.MinScore
	if minScore <= 0 {
		minScore = DefaultMinRubricScore
	}
	if w == 0 {
		return DistillGateDecision{
			Accepted:       false,
			EffectiveScore: eff,
			WJudgeMicro:    0,
			Reason:         "judge uncalibrated (w_judge == 0)",
		}, nil
	}
	weighted := eff * w
	if eff < minScore {
		reason := capNote
		if reason == "" {
			reason = fmt.Sprintf("score %d below threshold %d", eff, minScore)
		}
		return DistillGateDecision{
			Accepted:           false,
			EffectiveScore:     eff,
			WJudgeMicro:        w,
			WeightedScoreMicro: weighted,
			Reason:             reason,
		}, nil
	}
	return DistillGateDecision{
		Accepted:           true,
		EffectiveScore:     eff,
		WJudgeMicro:        w,
		WeightedScoreMicro: weighted,
		Reason:             "accepted by calibrated rubric gate",
	}, nil
}
