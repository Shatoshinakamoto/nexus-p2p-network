// =============================================================================
// File: P2P-AI-Gateways/Go/internal/rsmath/fair_econ.go
// Purpose: Black-Hole Whitepaper v6.0 Fair-Corridor & Anti-Greed safeguards:
//   - ComputeUnitCostPer1M: honest electricity + capex + PUE + egress + wear.
//   - CheckFairCorridor: enforces provider sustainability floor, consumer greed
//     ceiling, bounded take-rate (<=15% default), Always-Free Core, refundable
//     unused deposits, and soft-throttle degradation (no hard cliff lockouts).
//   - ConcentrationHHI: anti-monopoly Herfindahl-Hirschman Index checker.
// Security: CWE-20 (strict finite bounds), zero I/O/network calls.
// =============================================================================

package rsmath

import (
	"errors"
	"math"
	"math/bits"
)

// CorridorResult summarizes whether pricing & quotas stay inside the viable
// two-sided ecosystem corridor (Whitepaper v6.0 §2.18).
type CorridorResult struct {
	HostNetUSDPer1M  float64  `json:"host_net_usd_per_1m"`
	PriceToUnitRatio float64  `json:"price_to_unit_ratio"`
	InViableCorridor bool     `json:"in_viable_corridor"`
	Violations       []string `json:"violations,omitempty"`
}

// ComputeUnitCostPer1M computes true cost per 1M output tokens ($/1M tok).
func ComputeUnitCostPer1M(capexUSD, lifespanHours, totalWatts, pue, elecUSDPerKWh, tokensPerSec, utilization, egressGBPer1M, egressUSDPerGB, wearUSDPer1M, metaUSDPer1M float64) (float64, error) {
	if !finiteNonNeg(capexUSD) || !finitePos(lifespanHours) || !finiteNonNeg(totalWatts) || !finiteNonNeg(elecUSDPerKWh) {
		return 0, errors.New("invalid hardware/power inputs")
	}
	if math.IsNaN(pue) || math.IsInf(pue, 0) || pue < 1.0 || pue > 5.0 {
		return 0, errors.New("pue must be in [1.0, 5.0]")
	}
	if !finitePos(tokensPerSec) || math.IsNaN(utilization) || math.IsInf(utilization, 0) || utilization < 0.01 || utilization > 1.0 {
		return 0, errors.New("tokens_per_sec > 0 and utilization in [0.01, 1.0] required")
	}
	if !finiteNonNeg(egressGBPer1M) || !finiteNonNeg(egressUSDPerGB) || !finiteNonNeg(wearUSDPer1M) || !finiteNonNeg(metaUSDPer1M) {
		return 0, errors.New("egress/wear/meta values must be finite >= 0")
	}
	nodeHours := 1e6 / (3600.0 * tokensPerSec * utilization)
	hourly := (capexUSD / lifespanHours) + pue*(totalWatts/1000.0)*elecUSDPerKWh
	total := nodeHours*hourly + egressGBPer1M*egressUSDPerGB + wearUSDPer1M + metaUSDPer1M
	if !finiteNonNeg(total) {
		return 0, errors.New("unit cost overflowed finite bounds")
	}
	return total, nil
}

// CheckFairCorridor checks the two-sided Anti-Greed & Anti-Bankruptcy bounds.
func CheckFairCorridor(unitCost, price, takeRate, overageMult float64, alwaysFreeCore, refundableUnused, softThrottle bool) (CorridorResult, error) {
	if !finitePos(unitCost) || !finiteNonNeg(price) {
		return CorridorResult{}, errors.New("unit_cost > 0 and price >= 0 required")
	}
	if math.IsNaN(takeRate) || math.IsInf(takeRate, 0) || takeRate < 0 || takeRate > 1 {
		return CorridorResult{}, errors.New("take_rate must be in [0, 1]")
	}
	if !finiteNonNeg(overageMult) {
		return CorridorResult{}, errors.New("overage_mult must be finite >= 0")
	}
	hostNet := price * (1.0 - takeRate)
	ratio := price / unitCost
	if !finiteNonNeg(hostNet) || !finiteNonNeg(ratio) {
		return CorridorResult{}, errors.New("corridor ratio overflowed finite bounds")
	}
	var v []string
	if !alwaysFreeCore {
		v = append(v, "always_free_core_missing")
	}
	if hostNet < unitCost*1.15 {
		v = append(v, "provider_bankruptcy_risk")
	}
	if price > unitCost*1.50 {
		v = append(v, "greed_price_ceiling")
	}
	if takeRate > 0.15 {
		v = append(v, "greedy_take_rate")
	}
	if overageMult > 1.15 {
		v = append(v, "overage_gouging")
	}
	if !refundableUnused {
		v = append(v, "non_refundable_breakage")
	}
	if !softThrottle {
		v = append(v, "hard_cliff_lockout")
	}
	return CorridorResult{
		HostNetUSDPer1M:  hostNet,
		PriceToUnitRatio: ratio,
		InViableCorridor: len(v) == 0,
		Violations:       v,
	}, nil
}

// CheckFairCorridorMicroUSD validates integer micro-USD pricing and basis-point
// thresholds (1500 bps = 15% max take-rate, 11500 bps = 1.15x max overage) via
// CheckFairCorridor with exact uint64 boundary checks (CWE-681) so money-path
// callers stay float-free.
func CheckFairCorridorMicroUSD(unitCostMicroUSD, priceMicroUSD uint64, takeRateBPS, overageMultBPS int, alwaysFreeCore, refundableUnused, softThrottle bool) (CorridorResult, error) {
	if unitCostMicroUSD == 0 {
		return CorridorResult{}, errors.New("unit_cost_micro_usd must be > 0")
	}
	if takeRateBPS < 0 || takeRateBPS > 10000 {
		return CorridorResult{}, errors.New("take_rate_bps must be in [0, 10000]")
	}
	if overageMultBPS < 0 {
		return CorridorResult{}, errors.New("overage_mult_bps must be >= 0")
	}
	res, err := CheckFairCorridor(
		float64(unitCostMicroUSD)/1e6,
		float64(priceMicroUSD)/1e6,
		float64(takeRateBPS)/10000.0,
		float64(overageMultBPS)/10000.0,
		alwaysFreeCore,
		refundableUnused,
		softThrottle,
	)
	if err != nil {
		return res, err
	}
	addViolation := func(code string) {
		for _, existing := range res.Violations {
			if existing == code {
				return
			}
		}
		res.Violations = append(res.Violations, code)
		res.InViableCorridor = false
	}
	if takeRateBPS > 1500 {
		addViolation("greedy_take_rate")
	}
	if overageMultBPS > 11500 {
		addViolation("overage_gouging")
	}
	lhsHi, lhsLo := bits.Mul64(priceMicroUSD, uint64(10000-takeRateBPS))
	rhsHi, rhsLo := bits.Mul64(unitCostMicroUSD, 11500)
	if lhsHi < rhsHi || (lhsHi == rhsHi && lhsLo < rhsLo) {
		addViolation("provider_bankruptcy_risk")
	}
	pHi, pLo := bits.Mul64(priceMicroUSD, 100)
	cHi, cLo := bits.Mul64(unitCostMicroUSD, 150)
	if pHi > cHi || (pHi == cHi && pLo > cLo) {
		addViolation("greed_price_ceiling")
	}
	return res, nil
}

// ConcentrationHHI computes normalized Herfindahl-Hirschman Index and flags
// anti-monopoly concentration warnings (moderate >= 0.15, critical >= 0.25 or
// single operator > 0.33).
func ConcentrationHHI(shares []float64) (float64, string, error) {
	if len(shares) == 0 {
		return 0, "", errors.New("shares must be non-empty")
	}
	total := 0.0
	for _, s := range shares {
		if !finiteNonNeg(s) {
			return 0, "", errors.New("share must be finite >= 0")
		}
		total += s
	}
	if !finitePos(total) {
		return 0, "", errors.New("total share sum must be > 0")
	}
	hhi := 0.0
	maxShare := 0.0
	for _, s := range shares {
		norm := s / total
		hhi += norm * norm
		if norm > maxShare {
			maxShare = norm
		}
	}
	status := "competitive"
	if hhi >= 0.25 || maxShare > 0.33 {
		status = "critical_concentration"
	} else if hhi >= 0.15 {
		status = "moderate_concentration"
	}
	return hhi, status, nil
}
