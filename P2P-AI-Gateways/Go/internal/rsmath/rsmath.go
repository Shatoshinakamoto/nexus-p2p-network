// =============================================================================
// File: P2P-AI-Gateways/Go/internal/rsmath/rsmath.go
// Purpose: Black-Hole Whitepaper v2 pure analytical calculators:
//   - Reed-Solomon RS(k, m) erasure-coded network storage vs. 3x vs. monolithic
//   - CPU/PU roofline effective throughput & decode tok/s ceiling
//   - Energy-per-token (J/tok) estimator for CCR-5 idle-friendly scheduling
// Security: CWE-20 (strict finite positive bounds), zero I/O or network calls.
// =============================================================================

package rsmath

import (
	"errors"
	"math"
)

type StoragePlan struct {
	LogicalGB             float64 `json:"logical_gb"`
	RSNetworkGB           float64 `json:"rs_network_gb"`
	Repl3NetworkGB        float64 `json:"repl3_network_gb"`
	RSOverheadFactor      float64 `json:"rs_overhead_factor"`
	RSGBPerPeer           float64 `json:"rs_gb_per_peer"`
	ReductionVsMonolithic float64 `json:"reduction_vs_monolithic,omitempty"`
}

func EstimateRSStorage(logicalGB, monolithicGB float64, dataShards, parityShards, peerCount int) (StoragePlan, error) {
	if math.IsNaN(logicalGB) || math.IsInf(logicalGB, 0) || logicalGB <= 0 {
		return StoragePlan{}, errors.New("logical_gb must be finite > 0")
	}
	if dataShards < 1 || dataShards > 64 || parityShards < 0 || parityShards > 64 || peerCount < 1 {
		return StoragePlan{}, errors.New("data_shards in 1..64, parity_shards in 0..64, peer_count >= 1")
	}
	factor := float64(dataShards+parityShards) / float64(dataShards)
	rsNet := logicalGB * factor
	red := 0.0
	if !math.IsNaN(monolithicGB) && !math.IsInf(monolithicGB, 0) && monolithicGB > 0 {
		red = monolithicGB / rsNet
	}
	return StoragePlan{
		LogicalGB:             logicalGB,
		RSNetworkGB:           rsNet,
		Repl3NetworkGB:        logicalGB * 3.0,
		RSOverheadFactor:      factor,
		RSGBPerPeer:           rsNet / float64(peerCount),
		ReductionVsMonolithic: red,
	}, nil
}

type RooflineResult struct {
	RidgeIntensity    float64 `json:"ridge_intensity"`
	EffectiveGflops   float64 `json:"effective_gflops"`
	Bottleneck        string  `json:"bottleneck"`
	DecodeTokSCeiling float64 `json:"decode_tok_s_ceiling"`
}

func EvaluateRoofline(peakGflops, memBandwidthGBs, arithmeticIntensity, activeBytesGB float64) (RooflineResult, error) {
	for _, v := range []float64{peakGflops, memBandwidthGBs, arithmeticIntensity, activeBytesGB} {
		if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
			return RooflineResult{}, errors.New("all roofline inputs must be finite > 0")
		}
	}
	memBound := arithmeticIntensity * memBandwidthGBs
	eff := math.Min(peakGflops, memBound)
	bneck := "compute"
	if memBound < peakGflops {
		bneck = "memory_bandwidth"
	}
	return RooflineResult{
		RidgeIntensity:    peakGflops / memBandwidthGBs,
		EffectiveGflops:   eff,
		Bottleneck:        bneck,
		DecodeTokSCeiling: memBandwidthGBs / activeBytesGB,
	}, nil
}

func EnergyPerToken(pue, totalWatts, tokensPerSec float64) (float64, error) {
	if math.IsNaN(pue) || math.IsInf(pue, 0) || pue < 1.0 || pue > 5.0 {
		return 0, errors.New("pue must be finite in [1.0, 5.0]")
	}
	if math.IsNaN(totalWatts) || math.IsInf(totalWatts, 0) || totalWatts < 0 {
		return 0, errors.New("total_watts must be finite >= 0")
	}
	if math.IsNaN(tokensPerSec) || math.IsInf(tokensPerSec, 0) || tokensPerSec <= 0 {
		return 0, errors.New("tokens_per_sec must be finite > 0")
	}
	return (pue * totalWatts) / tokensPerSec, nil
}
