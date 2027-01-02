// =============================================================================
// File: P2P-AI-Gateways/Go/internal/kvreceipt/accounting.go
// Purpose: Honest 4-bucket KV memory accounting receipt validator inspired by
//          ashhart/HKV (MIT) and issue #1 ("Could Qwen4 cache stats show the
//          KV held between decode steps?").
// Security: CWE-20, CWE-190 (overflow-checked uint64 totals).
// =============================================================================

package kvreceipt

import (
	"errors"
	"math"
)

type Receipt struct {
	ModelID             string `json:"model_id"`
	ContextTokens       uint64 `json:"context_tokens"`
	ModelWeightsBytes   uint64 `json:"model_weights_bytes"`
	SSMLinearStateBytes uint64 `json:"ssm_linear_state_bytes"`
	ActiveHotKVBytes    uint64 `json:"active_hot_kv_bytes"`
	ColdSSDPagedBytes   uint64 `json:"cold_ssd_paged_bytes"`
	PrefillDurationMS   uint64 `json:"prefill_duration_ms"`
	ReopenDurationMS    uint64 `json:"reopen_duration_ms"`
}

type Summary struct {
	TotalLiveRAMVRAMBytes uint64 `json:"total_live_ram_vram_bytes"`
	TotalAllTiersBytes    uint64 `json:"total_all_tiers_bytes"`
	Honest                bool   `json:"honest"`
	Notes                 string `json:"notes"`
}

func safeAdd(a, b uint64) (uint64, error) {
	if a > math.MaxUint64-b {
		return 0, errors.New("byte counter overflow")
	}
	return a + b, nil
}

func ValidateAndSummarize(r Receipt) (Summary, error) {
	if r.ModelID == "" {
		return Summary{}, errors.New("model_id required")
	}
	if r.ContextTokens == 0 {
		return Summary{}, errors.New("context_tokens must be > 0")
	}
	if r.ModelWeightsBytes == 0 {
		return Summary{}, errors.New("model_weights_bytes must be > 0 (refuse partial headline stats)")
	}
	if r.ColdSSDPagedBytes > 0 && r.ActiveHotKVBytes == 0 {
		return Summary{}, errors.New("active_hot_kv_bytes must be > 0 when cold_ssd_paged_bytes > 0 (HKV/issues/1)")
	}
	live, err := safeAdd(r.ModelWeightsBytes, r.SSMLinearStateBytes)
	if err != nil {
		return Summary{}, err
	}
	live, err = safeAdd(live, r.ActiveHotKVBytes)
	if err != nil {
		return Summary{}, err
	}
	total, err := safeAdd(live, r.ColdSSDPagedBytes)
	if err != nil {
		return Summary{}, err
	}
	return Summary{
		TotalLiveRAMVRAMBytes: live,
		TotalAllTiersBytes:    total,
		Honest:                true,
		Notes:                 "Reports all 4 buckets separately: weights, linear/SSM state, active hot decode KV, and cold SSD bytes.",
	}, nil
}
