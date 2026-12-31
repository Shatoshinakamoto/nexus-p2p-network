// =============================================================================
// File: P2P-AI-Gateways/Go/internal/littlebit/budget.go
// Purpose: Clean-room R&D memory-footprint math inspired by sub-1-bit compression
//          research (arXiv:2506.13771, 2603.00042 — ZERO non-commercial code copied!).
//          Strictly gates sub-1-bit profiles as research-only until clean-room
//          weights & commercial licensing exist.
// Security: CWE-20 (finite positive parameter bounds), honest licensing gate.
// =============================================================================

package littlebit

import (
	"errors"
	"math"
)

const (
	MaxParamsBillions = 10_000.0
	MinBPW            = 0.05
	MaxBPW            = 32.0
)

// EstimateRequest specifies a theoretical parameter count and target bit-per-weight.
type EstimateRequest struct {
	ParamsBillions float64 `json:"params_billions"`
	TargetBPW      float64 `json:"target_bpw"`
	OverheadPct    float64 `json:"overhead_pct"`
	ForProduction  bool    `json:"for_production"`
}

// EstimateResult reports theoretical footprint (decimal GB + GiB), ratio vs FP16, and license gate.
type EstimateResult struct {
	FP16DecimalGB         float64 `json:"fp16_decimal_gb"`
	TargetDecimalGB       float64 `json:"target_decimal_gb"`
	TargetGiB             float64 `json:"target_gib"`
	CompressionRatioFP16  float64 `json:"compression_ratio_vs_fp16"`
	ResearchOnlySub1Bit   bool    `json:"research_only_sub_1bit"`
	CommercialLicenseNote string  `json:"commercial_license_note"`
}

// ErrResearchOnlyBlocked refuses production claims for sub-1-bit non-commercial R&D targets.
var ErrResearchOnlyBlocked = errors.New("littlebit: sub-1-bit targets are research-only (no clean-room commercial weights)")

// EstimateBudget calculates theoretical weight bytes (excluding KV cache and runtime state).
func EstimateBudget(req EstimateRequest) (EstimateResult, error) {
	if math.IsNaN(req.ParamsBillions) || math.IsInf(req.ParamsBillions, 0) || req.ParamsBillions <= 0 || req.ParamsBillions > MaxParamsBillions {
		return EstimateResult{}, errors.New("params_billions must be finite in (0, 10000]")
	}
	if math.IsNaN(req.TargetBPW) || math.IsInf(req.TargetBPW, 0) || req.TargetBPW < MinBPW || req.TargetBPW > MaxBPW {
		return EstimateResult{}, errors.New("target_bpw must be finite in [0.05, 32]")
	}
	if math.IsNaN(req.OverheadPct) || math.IsInf(req.OverheadPct, 0) || req.OverheadPct < 0 || req.OverheadPct > 200 {
		return EstimateResult{}, errors.New("overhead_pct must be finite in [0, 200]")
	}
	sub1 := req.TargetBPW < 1.0
	if sub1 && req.ForProduction {
		return EstimateResult{}, ErrResearchOnlyBlocked
	}
	params := req.ParamsBillions * 1e9
	fp16Bytes := params * 2.0
	targetBytes := (params * req.TargetBPW / 8.0) * (1.0 + req.OverheadPct/100.0)
	note := "Standard precision/quantization tier; still verify individual model SPDX license."
	if sub1 {
		note = "Clean-room math estimate only; upstream LittleBit research is non-commercial (do not link/copy code)."
	}
	return EstimateResult{
		FP16DecimalGB:         round3(fp16Bytes / 1e9),
		TargetDecimalGB:       round3(targetBytes / 1e9),
		TargetGiB:             round3(targetBytes / (1024.0 * 1024.0 * 1024.0)),
		CompressionRatioFP16:  round3(fp16Bytes / targetBytes),
		ResearchOnlySub1Bit:   sub1,
		CommercialLicenseNote: note,
	}, nil
}

func round3(v float64) float64 {
	return math.Round(v*1000.0) / 1000.0
}
