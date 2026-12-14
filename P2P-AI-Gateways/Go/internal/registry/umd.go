package registry

// umd.go -- (moved from package gateway by ADR-051 R-3 step 4, 2026-12-12; no behaviour change) the optional
// universal model descriptor (UMD) block on a catalog entry and its load-time validator.
//
// Purpose: the registry package owns the operator's model allow-list (catalog.go); a catalog entry may carry one
// `umd` block of operator-declared priors. The recommendation engine that consumes it stays in package gateway
// (models_umd.go) and reaches this type through a forwarding alias.
// Inputs / trust boundaries: operator catalog file (trusted once integrity checks pass); every number is a declared
// prior, never a measurement a node can forge.
// Security controls: CWE-20 / NIST SI-10 every numeric field bounded and finite at load (fail closed);
// CWE-190 / CWE-400 bounded values keep the scheduling math from overflowing.
// Dependencies: standard library only.

import (
	"fmt"
	"math"
)

// ModelUMD is the optional per-model descriptor block (page 02 §6, subset of the proposed UMD).
// Its fields are all optional; an absent block means "behave exactly as today" (the recommender
// skips this entry or uses neutral priors), so operators who never adopt Auto keep the old path.
type ModelUMD struct {
	// Architecture (used to estimate speed and KV when no explicit numbers are present).
	ParamsB   float64 `json:"params_b,omitempty"` // total parameters in billions
	ActiveB   float64 `json:"active_b,omitempty"` // active parameters per token (MoE); 0 = dense = ParamsB
	KVHeads   int     `json:"kv_heads,omitempty"` // attention.head_count_kv
	HeadDim   int     `json:"head_dim,omitempty"` // attention.key_length
	NativeCtx int     `json:"native_ctx,omitempty"`

	// Weights size in GB for the quantized artefact (the actual resident size).
	WeightsGB float64 `json:"weights_gb,omitempty"`

	// Quality index (0-100) from the network's own evaluation rounds (Autopilot evals, NEXUS
	// parity runs). Source is a free-form reference the operator records. Absent means unknown
	// — Recommend() then uses a neutral prior and marks the pick QualityKnown=false.
	Quality       float64 `json:"quality,omitempty"`
	QualitySource string  `json:"quality_source,omitempty"`

	// DecodeTPS / PrefillTPS / Slots: operator-measured speed priors for a reference machine.
	// Only the *node* that runs a benchmark should populate them, and the gateway treats them
	// as a prior (page 02 §3 "Advertise" rules apply when wired into scheduling). The
	// recommender uses them when the caller did not pass a machine-specific DecodeTPS.
	DecodeTPS  float64 `json:"decode_tps,omitempty"`
	PrefillTPS float64 `json:"prefill_tps,omitempty"`
	Slots      int     `json:"slots,omitempty"`
}

// Bounds for the numeric UMD fields. Chosen wide enough to admit every real model, tight enough
// to catch typos: 0..100,000 for billions-parameters, 0..10,000 GB for weight size, 0..100 for
// quality, 0..10,000,000 tok/s for measurements.
const (
	umdMaxParamsB   = 100000
	umdMaxWeightsGB = 10000
	umdMaxQuality   = 100
	umdMaxTPS       = 10000000
	umdMaxKVDim     = 1000000
	umdMaxNativeCtx = 1 << 24
	umdMaxSlots     = 1000
)

// ValidateUMD returns nil for an absent block or a well-formed one, and an error phrase
// otherwise. It is called from ParseModelCatalog at load so a malformed block stops the gateway.
//
// SECURITY: bounded values prevent a hostile catalog (or an operator typo) from making the
// scheduling math underflow, overflow or fan out (CWE-20, CWE-190, CWE-400). All values are
// checked to be finite first, so a NaN or Inf cannot slip through (CWE-704 / CWE-369).
func ValidateUMD(u *ModelUMD) error {
	if u == nil {
		return nil
	}
	for name, v := range map[string]float64{
		"params_b": u.ParamsB, "active_b": u.ActiveB, "weights_gb": u.WeightsGB,
		"quality": u.Quality, "decode_tps": u.DecodeTPS, "prefill_tps": u.PrefillTPS,
	} {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("umd.%s must be a finite number", name)
		}
	}
	if u.ParamsB < 0 || u.ParamsB > umdMaxParamsB {
		return fmt.Errorf("umd.params_b must be 0..%d", umdMaxParamsB)
	}
	if u.ActiveB < 0 || u.ActiveB > umdMaxParamsB {
		return fmt.Errorf("umd.active_b must be 0..%d", umdMaxParamsB)
	}
	if u.ActiveB > 0 && u.ParamsB > 0 && u.ActiveB > u.ParamsB {
		return fmt.Errorf("umd.active_b (%v) cannot exceed params_b (%v)", u.ActiveB, u.ParamsB)
	}
	if u.WeightsGB < 0 || u.WeightsGB > umdMaxWeightsGB {
		return fmt.Errorf("umd.weights_gb must be 0..%d", umdMaxWeightsGB)
	}
	if u.KVHeads < 0 || u.KVHeads > umdMaxKVDim {
		return fmt.Errorf("umd.kv_heads must be 0..%d", umdMaxKVDim)
	}
	if u.HeadDim < 0 || u.HeadDim > umdMaxKVDim {
		return fmt.Errorf("umd.head_dim must be 0..%d", umdMaxKVDim)
	}
	if u.NativeCtx < 0 || u.NativeCtx > umdMaxNativeCtx {
		return fmt.Errorf("umd.native_ctx must be 0..%d", umdMaxNativeCtx)
	}
	if u.Quality < 0 || u.Quality > umdMaxQuality {
		return fmt.Errorf("umd.quality must be 0..%d", umdMaxQuality)
	}
	if len(u.QualitySource) > 256 {
		return fmt.Errorf("umd.quality_source exceeds 256 bytes")
	}
	if u.DecodeTPS < 0 || u.DecodeTPS > umdMaxTPS {
		return fmt.Errorf("umd.decode_tps must be 0..%d", umdMaxTPS)
	}
	if u.PrefillTPS < 0 || u.PrefillTPS > umdMaxTPS {
		return fmt.Errorf("umd.prefill_tps must be 0..%d", umdMaxTPS)
	}
	if u.Slots < 0 || u.Slots > umdMaxSlots {
		return fmt.Errorf("umd.slots must be 0..%d", umdMaxSlots)
	}
	return nil
}
