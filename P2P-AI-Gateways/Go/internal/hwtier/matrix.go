// =============================================================================
// File: P2P-AI-Gateways/Go/internal/hwtier/matrix.go
// Purpose: 3-axis hardware placement (20 PU classes x DDR3..6/HBM/SRAM x
//          HDD/SSD/NVMe), Dory 2.0 homogeneous k-pool isolation, MaxxBot
//          unload-after-tick hint, and Smith Chart Möbius |Γ| impedance check.
// Security: CWE-20, CWE-400; NIST CM-7/SC-5/SI-10.
// =============================================================================

package hwtier

import (
	"errors"
	"fmt"
	"math"
)

var validPU = map[string]bool{
	"cpu": true, "gpu": true, "ppu": true, "apu": true, "spu": true,
	"npu": true, "tpu": true, "lpu": true, "mcu": true, "isp": true,
	"security_proc": true, "asic": true, "fpga": true, "dpu": true, "wse": true,
	"neuromorphic": true, "photonic": true, "qpu": true, "tsu": true, "biological": true,
}

var validRAM = map[string]bool{
	"ddr3": true, "ddr4": true, "ddr5": true, "ddr6": true,
	"lpddr5x": true, "hbm3e": true, "hbm4": true, "sram": true,
}

var validStorage = map[string]bool{
	"hdd": true, "sata_ssd": true, "nvme_gen3": true, "nvme_gen4": true, "nvme_gen5": true,
}

type PlacementRequest struct {
	PUClass         string  `json:"pu_class"`
	RAMTier         string  `json:"ram_tier"`
	StorageTier     string  `json:"storage_tier"`
	StreamMoE       bool    `json:"stream_moe_from_disk"`
	LoopK           int     `json:"loop_k"`
	UnloadAfterTick bool    `json:"unload_after_tick"`
	FetchMS         float64 `json:"fetch_ms"`
	ComputeMS       float64 `json:"compute_ms"`
}

type PlacementDecision struct {
	Allowed         bool    `json:"allowed"`
	PoolTag         string  `json:"pool_tag"`
	Reason          string  `json:"reason"`
	MobiusGamma     float64 `json:"mobius_gamma"`
	MobiusAbsGamma  float64 `json:"mobius_abs_gamma"`
	UnloadAfterTick bool    `json:"unload_after_tick"`
}

func EvaluatePlacement(req PlacementRequest) (PlacementDecision, error) {
	if !validPU[req.PUClass] {
		return PlacementDecision{}, fmt.Errorf("unknown pu_class %q", req.PUClass)
	}
	if !validRAM[req.RAMTier] {
		return PlacementDecision{}, fmt.Errorf("unknown ram_tier %q", req.RAMTier)
	}
	if !validStorage[req.StorageTier] {
		return PlacementDecision{}, fmt.Errorf("unknown storage_tier %q", req.StorageTier)
	}
	if req.LoopK < 0 || req.LoopK > 4 {
		return PlacementDecision{}, errors.New("loop_k must be in 0..4 (0=non-looped)")
	}
	if math.IsNaN(req.FetchMS) || math.IsInf(req.FetchMS, 0) || req.FetchMS < 0 ||
		math.IsNaN(req.ComputeMS) || math.IsInf(req.ComputeMS, 0) || req.ComputeMS <= 0 {
		return PlacementDecision{}, errors.New("fetch_ms must be >=0 and compute_ms must be >0")
	}
	// Normalize by max(fetch, compute) so extreme finite magnitudes never overflow to NaN (CWE-190).
	scale := req.FetchMS
	if req.ComputeMS > scale {
		scale = req.ComputeMS
	}
	nf := req.FetchMS / scale
	nc := req.ComputeMS / scale
	gamma := (nf - nc) / (nf + nc)
	if gamma < -1.0 {
		gamma = -1.0
	} else if gamma > 1.0 {
		gamma = 1.0
	}
	absG := math.Abs(gamma)
	poolTag := "standard"
	if req.LoopK > 0 {
		poolTag = fmt.Sprintf("loop-k-%d", req.LoopK)
	}
	if req.StreamMoE && (req.StorageTier == "hdd" || req.StorageTier == "sata_ssd") {
		return PlacementDecision{
			Allowed:         false,
			PoolTag:         poolTag,
			Reason:          "MoE cold-expert streaming requires PCIe NVMe (Gen3/4/5); HDD/SATA SSD causes severe stall mismatch",
			MobiusGamma:     gamma,
			MobiusAbsGamma:  absG,
			UnloadAfterTick: req.UnloadAfterTick,
		}, nil
	}
	return PlacementDecision{
		Allowed:         true,
		PoolTag:         poolTag,
		Reason:          "placement permitted; isolate looped requests by pool_tag to avoid 173->67 tok/s slowdown",
		MobiusGamma:     gamma,
		MobiusAbsGamma:  absG,
		UnloadAfterTick: req.UnloadAfterTick,
	}, nil
}
