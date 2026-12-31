// =============================================================================
// File: P2P-AI-Gateways/Go/internal/agent/anti_goodhart.go
// Purpose: Anti-Goodhart / 3-loop promotion gate inspired by Anthropic's
//          Python->Rust Messages API migration (_ilmo4UVkdU): rejects agent
//          claims backed only by synthetic unit tests when shadow / real-traffic
//          parity coverage or independent review is missing.
// Security:
//   - CWE-20 / CWE-754: rejects out-of-range basis points (0..10000) and fails
//     closed when shadow parity or independent review lags synthetic pass rate.
// =============================================================================

package agent

import (
	"errors"
	"fmt"
)

// ErrInvalidParityInput is returned for invalid basis-point inputs or negative counts.
var ErrInvalidParityInput = errors.New("agent: invalid anti-goodhart parity input")

// AntiGoodhartRequest holds measured rates in integer basis points (0..10000 = 0..100%).
type AntiGoodhartRequest struct {
	SyntheticPassBPS     int  `json:"synthetic_pass_bps"`
	ShadowParityBPS      int  `json:"shadow_parity_bps"`
	ShadowSamples        int  `json:"shadow_samples"`
	MinShadowSamples     int  `json:"min_shadow_samples"`
	MinShadowParityBPS   int  `json:"min_shadow_parity_bps"`
	IndependentReviewOK  bool `json:"independent_review_ok"`
	AgentModifiedTestDir bool `json:"agent_modified_test_dir"`
}

// AntiGoodhartDecision explains whether promotion is permitted or held.
type AntiGoodhartDecision struct {
	Approved bool     `json:"approved"`
	Reasons  []string `json:"reasons"`
}

// EvaluateAntiGoodhartGate enforces real-traffic shadow parity & anti-reward-hacking rules.
func EvaluateAntiGoodhartGate(req AntiGoodhartRequest) (AntiGoodhartDecision, error) {
	if req.SyntheticPassBPS < 0 || req.SyntheticPassBPS > 10000 ||
		req.ShadowParityBPS < 0 || req.ShadowParityBPS > 10000 ||
		req.MinShadowParityBPS < 0 || req.MinShadowParityBPS > 10000 ||
		req.ShadowSamples < 0 || req.MinShadowSamples < 0 {
		return AntiGoodhartDecision{}, fmt.Errorf("%w: basis points must be 0..10000 and counts non-negative", ErrInvalidParityInput)
	}
	minSamples := req.MinShadowSamples
	if minSamples == 0 {
		minSamples = 20
	}
	minParity := req.MinShadowParityBPS
	if minParity == 0 {
		minParity = 9500 // 95.00%
	}

	reasons := make([]string, 0)
	if req.AgentModifiedTestDir {
		reasons = append(reasons, "agent_modified_test_dir_requires_human_audit")
	}
	if !req.IndependentReviewOK {
		reasons = append(reasons, "missing_independent_reviewer_approval")
	}
	if req.ShadowSamples < minSamples {
		reasons = append(reasons, "insufficient_shadow_traffic_samples")
	}
	if req.ShadowParityBPS < minParity {
		reasons = append(reasons, "shadow_parity_below_threshold")
	}
	if req.SyntheticPassBPS >= 9500 && req.ShadowParityBPS < 5000 {
		reasons = append(reasons, "goodhart_divergence_synthetic_vs_real")
	}
	return AntiGoodhartDecision{
		Approved: len(reasons) == 0,
		Reasons:  reasons,
	}, nil
}
