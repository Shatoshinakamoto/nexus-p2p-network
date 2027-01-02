// =============================================================================
// File: P2P-AI-Gateways/Go/internal/netbalance/v7.go
// Purpose: Black-Hole Whitepaper v7.0 §2.19-2.20 queueing and transfer gates:
//   - CheckMG1QueueWait: Pollaczek-Khinchine M/G/1 heavy-tail wait estimator.
//   - ShouldShipKVCache: length-independent KV-migration vs recompute gate.
//   - EvaluateRANSCostGate: closed-form lossless entropy-coding cutoff.
// Security: CWE-20 strict finite bounds; zero I/O or network calls.
// =============================================================================

package netbalance

import (
	"errors"
	"math"
)

// MG1QueueResult summarizes Pollaczek-Khinchine M/G/1 steady-state queueing wait.
type MG1QueueResult struct {
	Rho                 float64 `json:"rho"`
	SquaredCoeffVar     float64 `json:"squared_coeff_var"`
	Stable              bool    `json:"stable"`
	Saturated           bool    `json:"saturated"`
	MM1WaitSec          float64 `json:"mm1_wait_sec"`
	MeanWaitSec         float64 `json:"mean_wait_sec"`
	HeavyTailMultiplier float64 `json:"heavy_tail_multiplier"`
}

// CheckMG1QueueWait computes mean queueing wait W_q = (rho/(1-rho)) * ((1+cs2)/2) * E[S].
// Returns Stable=false (and infinite waits encoded as -1 for JSON safety) when rho >= 1.
func CheckMG1QueueWait(rho, meanServiceSec, squaredCoeffVar float64) (MG1QueueResult, error) {
	if !isFiniteNonNeg(rho) {
		return MG1QueueResult{}, errors.New("rho must be finite >= 0")
	}
	if !isFinitePos(meanServiceSec) {
		return MG1QueueResult{}, errors.New("mean_service_sec must be finite > 0")
	}
	if !isFiniteNonNeg(squaredCoeffVar) {
		return MG1QueueResult{}, errors.New("squared_coeff_var must be finite >= 0")
	}
	mult := (1.0 + squaredCoeffVar) / 2.0
	if !isFiniteNonNeg(mult) {
		return MG1QueueResult{}, errors.New("squared_coeff_var overflowed finite bounds")
	}
	if rho >= 1.0 {
		return MG1QueueResult{
			Rho:                 round4(rho),
			SquaredCoeffVar:     round4(squaredCoeffVar),
			Stable:              false,
			Saturated:           true,
			MM1WaitSec:          -1,
			MeanWaitSec:         -1,
			HeavyTailMultiplier: round4(mult),
		}, nil
	}
	mm1 := (rho / (1.0 - rho)) * meanServiceSec
	wait := mm1 * mult
	if !isFiniteNonNeg(mm1) || !isFiniteNonNeg(wait) {
		return MG1QueueResult{}, errors.New("computed queue wait overflowed finite bounds")
	}
	return MG1QueueResult{
		Rho:                 round4(rho),
		SquaredCoeffVar:     round4(squaredCoeffVar),
		Stable:              true,
		Saturated:           rho >= 0.80,
		MM1WaitSec:          round3(mm1),
		MeanWaitSec:         round3(wait),
		HeavyTailMultiplier: round4(mult),
	}, nil
}

// KVMigrationResult reports whether shipping KV cache beats recomputing prefill.
type KVMigrationResult struct {
	BreakevenGbps float64 `json:"breakeven_gbps"`
	LinkGbps      float64 `json:"link_gbps"`
	ShipWins      bool    `json:"ship_wins"`
	MarginRatio   float64 `json:"margin_ratio"`
}

// ShouldShipKVCache evaluates B_link > kvBytesPerToken * prefillTokPerSec * 8 / 1e9.
func ShouldShipKVCache(kvBytesPerToken, prefillTokPerSec, linkGbps float64) (KVMigrationResult, error) {
	if !isFiniteNonNeg(kvBytesPerToken) || !isFinitePos(prefillTokPerSec) || !isFinitePos(linkGbps) {
		return KVMigrationResult{}, errors.New("invalid KV migration parameters")
	}
	breakeven := (kvBytesPerToken * prefillTokPerSec * 8.0) / 1e9
	if !isFiniteNonNeg(breakeven) {
		return KVMigrationResult{}, errors.New("computed break-even overflowed finite bounds")
	}
	margin := math.MaxFloat64
	if breakeven > 0 {
		margin = round4(linkGbps / breakeven)
	}
	return KVMigrationResult{
		BreakevenGbps: round4(breakeven),
		LinkGbps:      round4(linkGbps),
		ShipWins:      linkGbps > breakeven,
		MarginRatio:   margin,
	}, nil
}

// RANSCostGateResult reports whether on-the-fly lossless decompression beats raw reads.
type RANSCostGateResult struct {
	BreakevenBandwidthMBs float64 `json:"breakeven_bandwidth_mbs"`
	StorageBandwidthMBs   float64 `json:"storage_bandwidth_mbs"`
	RANSWins              bool    `json:"rans_wins"`
}

// EvaluateRANSCostGate evaluates storageBandwidthMBs < decompressMBs * (1 - ratio).
func EvaluateRANSCostGate(storageBandwidthMBs, decompressMBs, ratio float64) (RANSCostGateResult, error) {
	if !isFinitePos(storageBandwidthMBs) || !isFinitePos(decompressMBs) || !isFinitePos(ratio) || ratio >= 1.0 {
		return RANSCostGateResult{}, errors.New("storage/decompress must be finite > 0 and ratio in (0, 1)")
	}
	breakeven := decompressMBs * (1.0 - ratio)
	return RANSCostGateResult{
		BreakevenBandwidthMBs: round3(breakeven),
		StorageBandwidthMBs:   round3(storageBandwidthMBs),
		RANSWins:              storageBandwidthMBs < breakeven,
	}, nil
}
