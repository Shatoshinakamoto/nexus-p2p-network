// =============================================================================
// File: P2P-AI-Gateways/Go/internal/rsmath/v7.go
// Purpose: Black-Hole Whitepaper v7.0 §§2.19-2.21 helpers:
//   - DoryLoopComputeMultiplier / ScaleUnitCostForLoop (k-scaled compute billing)
//   - CheckAdditiveRoofline (multi-tier VRAM + RAM + NVMe + PCIe time/token)
//   - SolveQuotaLending (work-conserving fair-share + consented lending)
// Security: CWE-20 strict finite bounds; zero I/O or network calls.
// =============================================================================

package rsmath

import (
	"errors"
	"math"
)

// DoryLoopComputeMultiplier computes (base + (k-1)*delta) / base for Dory 2.0
// looped execution (k in 1..16).
func DoryLoopComputeMultiplier(loopCount int, baseParamsB, deltaParamsB float64) (float64, error) {
	if loopCount < 1 || loopCount > 16 || !finitePos(baseParamsB) || !finiteNonNeg(deltaParamsB) {
		return 0, errors.New("loop_count must be 1..16, base_params_b > 0, delta_params_b >= 0")
	}
	if loopCount == 1 {
		return 1.0, nil
	}
	mult := (baseParamsB + float64(loopCount-1)*deltaParamsB) / baseParamsB
	if !finitePos(mult) {
		return 0, errors.New("loop compute multiplier overflowed finite bounds")
	}
	return mult, nil
}

// ScaleUnitCostForLoop scales unit USD per 1M tokens by Dory 2.0 loop depth k.
func ScaleUnitCostForLoop(unitCostUSDPer1M float64, loopCount int, baseParamsB, deltaParamsB float64) (float64, error) {
	if !finiteNonNeg(unitCostUSDPer1M) {
		return 0, errors.New("unit_cost_usd_per_1m must be finite >= 0")
	}
	mult, err := DoryLoopComputeMultiplier(loopCount, baseParamsB, deltaParamsB)
	if err != nil {
		return 0, err
	}
	scaled := unitCostUSDPer1M * mult
	if !finiteNonNeg(scaled) {
		return 0, errors.New("scaled unit cost overflowed finite bounds")
	}
	return scaled, nil
}

// AdditiveRooflineInput describes per-token work across a 4-tier hierarchy.
type AdditiveRooflineInput struct {
	FLOPsActiveGFLOPs float64
	PeakGFLOPs        float64
	BytesHotGB        float64
	BWVRAMGBs         float64
	BytesWarmGB       float64
	BWRAMGBs          float64
	BytesColdGB       float64
	BWNVMeGBs         float64
	BytesXferGB       float64
	BWPCIeGBs         float64
}

// AdditiveRooflineResult returns multi-tier token latency and ceiling tok/s.
type AdditiveRooflineResult struct {
	ComputeTimeSec float64 `json:"compute_time_sec"`
	MemoryTimeSec  float64 `json:"memory_time_sec"`
	TokenTimeSec   float64 `json:"token_time_sec"`
	TokPerSecCeil  float64 `json:"tok_per_sec_ceil"`
	Bottleneck     string  `json:"bottleneck"`
}

// CheckAdditiveRoofline evaluates T_tok = max(FLOPs/P, B_hot/BW_VRAM + B_warm/BW_RAM + B_cold/BW_NVMe + B_xfer/BW_PCIe).
func CheckAdditiveRoofline(in AdditiveRooflineInput) (AdditiveRooflineResult, error) {
	if !finiteNonNeg(in.FLOPsActiveGFLOPs) || !finitePos(in.PeakGFLOPs) {
		return AdditiveRooflineResult{}, errors.New("flops_active >= 0 and peak_gflops > 0 required")
	}
	tiers := [4][2]float64{
		{in.BytesHotGB, in.BWVRAMGBs},
		{in.BytesWarmGB, in.BWRAMGBs},
		{in.BytesColdGB, in.BWNVMeGBs},
		{in.BytesXferGB, in.BWPCIeGBs},
	}
	memSec := 0.0
	for _, t := range tiers {
		if !finiteNonNeg(t[0]) || (t[0] > 0 && !finitePos(t[1])) || (!finiteNonNeg(t[1])) {
			return AdditiveRooflineResult{}, errors.New("tier bytes must be >= 0 and active tier bandwidth > 0")
		}
		if t[0] > 0 {
			memSec += t[0] / t[1]
		}
	}
	compSec := in.FLOPsActiveGFLOPs / in.PeakGFLOPs
	tokSec := math.Max(compSec, memSec)
	if !finitePos(tokSec) {
		return AdditiveRooflineResult{}, errors.New("token latency must be finite > 0")
	}
	bn := "memory_hierarchy"
	if compSec >= memSec {
		bn = "compute"
	}
	return AdditiveRooflineResult{
		ComputeTimeSec: compSec,
		MemoryTimeSec:  memSec,
		TokenTimeSec:   tokSec,
		TokPerSecCeil:  1.0 / tokSec,
		Bottleneck:     bn,
	}, nil
}

// QuotaLendingResult captures work-conserving fair-share consented lending (QUOTA_SHARE.md).
type QuotaLendingResult struct {
	TotalLimit      float64 `json:"total_limit"`
	LentPool        float64 `json:"lent_pool"`
	Borrowed        float64 `json:"borrowed"`
	BorrowAvailable float64 `json:"borrow_available"`
	SaturationMode  string  `json:"saturation_mode"`
}

// SolveQuotaLending computes share_k, idle_k, lent, taken, and borrowAvailable.
// weightsPct and lendPct are in [0, 100]; utilizationRatio < 0.5 selects "generous", else "strict".
func SolveQuotaLending(totalLimit float64, weightsPct, consumed, lendPct []float64) (QuotaLendingResult, error) {
	if !finitePos(totalLimit) {
		return QuotaLendingResult{}, errors.New("total_limit must be finite > 0")
	}
	n := len(weightsPct)
	if n == 0 || len(consumed) != n || len(lendPct) != n {
		return QuotaLendingResult{}, errors.New("weights, consumed, and lend slices must be non-empty and equal length")
	}
	var lent, taken, totalConsumed, weightSum float64
	for i := 0; i < n; i++ {
		if !finiteNonNeg(weightsPct[i]) || weightsPct[i] > 100 || !finiteNonNeg(consumed[i]) || !finiteNonNeg(lendPct[i]) || lendPct[i] > 100 {
			return QuotaLendingResult{}, errors.New("quota percentages must be in [0,100] and consumed >= 0")
		}
		weightSum += weightsPct[i]
		totalConsumed += consumed[i]
		share := (weightsPct[i] / 100.0) * totalLimit
		idle := math.Max(0, share-consumed[i])
		lent += (lendPct[i] / 100.0) * idle
		taken += math.Max(0, consumed[i]-share)
	}
	if weightSum > 100.0001 {
		return QuotaLendingResult{}, errors.New("weights_pct sum must not exceed 100")
	}
	mode := "generous"
	if totalConsumed/totalLimit >= 0.5 {
		mode = "strict"
	}
	return QuotaLendingResult{
		TotalLimit:      totalLimit,
		LentPool:        lent,
		Borrowed:        taken,
		BorrowAvailable: math.Max(0, lent-taken),
		SaturationMode:  mode,
	}, nil
}
