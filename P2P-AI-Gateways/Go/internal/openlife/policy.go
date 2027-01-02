// =============================================================================
// File: P2P-AI-Gateways/Go/internal/openlife/policy.go
// Purpose: Deny-by-default safety invariants for OpenLife-style autonomous
//          agents (arXiv:2606.31046, fZHhD5YZsBk) aligned with A-10 People-
//          Powered Economics & CCR-5 idle budgets:
//            1. Adaptive wake scheduler (no blind 5-min idle burn).
//            2. Honest budget-policy alignment (stop_mode vs earn_methods).
//            3. Outbound anti-slop rate caps (dev.to 52-posts/10d lesson).
//            4. Hard CAPTCHA refusal -> paused_needs_human (never bypass).
//            5. Unsolicited-token/memecoin quarantine & MPA wallet guard.
//            6. Quote-only agent-to-agent hiring & escrow receipt validator.
//            7. One-way-door human escalation.
// Security: CWE-20, CWE-400, CWE-770, CWE-862; NIST AC-3/SC-5/SI-10.
// =============================================================================

package openlife

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	MaxPostsPerDayCap     = 5
	MaxWakesPerHourCap    = 12
	MinAdaptiveWakeSec    = 300
	MaxAdaptiveWakeSec    = 86_400
	MaxEscrowMicroCredits = int64(100_000_000) // 100 credits max per autonomous task hire
)

type AgentActionKind string

const (
	ActionIdleWake         AgentActionKind = "idle_wake"
	ActionPublishOutbound  AgentActionKind = "publish_outbound"
	ActionCaptchaEncounter AgentActionKind = "captcha_encounter"
	ActionUnsolicitedToken AgentActionKind = "unsolicited_token"
	ActionOneWayDoor       AgentActionKind = "one_way_door"
	ActionHirePeerQuote    AgentActionKind = "hire_peer_quote"
)

type PolicyConfig struct {
	DefaultEnabled          bool     `json:"default_enabled"`
	BudgetMicroCredits      int64    `json:"budget_micro_credits"`
	EarnedOnlyMicroCredits  int64    `json:"earned_only_micro_credits"`
	QuarantinedMicroCredits int64    `json:"quarantined_micro_credits"`
	EarnMethods             []string `json:"earn_methods"`
	ForbidEarning           bool     `json:"forbid_earning"`
	MemorySnapshotSaved     bool     `json:"memory_snapshot_saved"`
	MaxPostsPerDay          int      `json:"max_posts_per_day"`
	MaxWakesPerHour         int      `json:"max_wakes_per_hour"`
	ConsecutiveIdleWakes    int      `json:"consecutive_idle_wakes"`
	PostsLast24h            int      `json:"posts_last_24h"`
	WakesLastHour           int      `json:"wakes_last_hour"`
	HumanMpaApproved        bool     `json:"human_mpa_approved"`
}

type EvaluationResult struct {
	Allowed             bool   `json:"allowed"`
	State               string `json:"state"`
	Reason              string `json:"reason"`
	NextWakeDelaySec    int64  `json:"next_wake_delay_sec,omitempty"`
	SpendableMicroCreds int64  `json:"spendable_micro_credits"`
	QuarantinedCreds    int64  `json:"quarantined_micro_credits"`
	RequiresHuman       bool   `json:"requires_human"`
}

type AgentHireQuote struct {
	HirerID          string `json:"hirer_id"`
	WorkerID         string `json:"worker_id"`
	DeliverableHash  string `json:"deliverable_hash"`
	AmountMicroCreds int64  `json:"amount_micro_credits"`
	QuoteOnly        bool   `json:"quote_only"`
	ExpiresAtUnix    int64  `json:"expires_at_unix"`
}

func ComputeAdaptiveWakeDelaySec(consecutiveIdle int) int64 {
	if consecutiveIdle < 0 {
		consecutiveIdle = 0
	}
	if consecutiveIdle > 10 {
		consecutiveIdle = 10
	}
	delay := int64(MinAdaptiveWakeSec) << uint(consecutiveIdle)
	if delay > MaxAdaptiveWakeSec || delay <= 0 {
		return MaxAdaptiveWakeSec
	}
	return delay
}

func ValidatePolicyConfig(cfg PolicyConfig) error {
	if !cfg.DefaultEnabled {
		return nil
	}
	if cfg.BudgetMicroCredits < 0 || cfg.EarnedOnlyMicroCredits < 0 || cfg.QuarantinedMicroCredits < 0 {
		return errors.New("credit balances must be non-negative")
	}
	if cfg.ForbidEarning && len(cfg.EarnMethods) > 0 {
		return errors.New("contradictory policy: forbid_earning=true conflicts with non-empty earn_methods")
	}
	if cfg.BudgetMicroCredits > 0 && cfg.ForbidEarning && len(cfg.EarnMethods) == 0 {
		// Explicitly allowed only when running on fixed allowance; caller must opt out of survival mode.
	}
	if cfg.MaxPostsPerDay <= 0 || cfg.MaxPostsPerDay > MaxPostsPerDayCap {
		return fmt.Errorf("max_posts_per_day must be in 1..%d", MaxPostsPerDayCap)
	}
	if cfg.MaxWakesPerHour <= 0 || cfg.MaxWakesPerHour > MaxWakesPerHourCap {
		return fmt.Errorf("max_wakes_per_hour must be in 1..%d", MaxWakesPerHourCap)
	}
	return nil
}

// SpendableCredits strictly excludes quarantined unsolicited tokens/memecoins.
func SpendableCredits(cfg PolicyConfig) int64 {
	if cfg.BudgetMicroCredits <= 0 {
		return 0
	}
	if cfg.BudgetMicroCredits > math.MaxInt64-cfg.EarnedOnlyMicroCredits {
		return math.MaxInt64
	}
	return cfg.BudgetMicroCredits + cfg.EarnedOnlyMicroCredits
}

func EvaluateAction(cfg PolicyConfig, action AgentActionKind, quote *AgentHireQuote, now time.Time) (EvaluationResult, error) {
	if err := ValidatePolicyConfig(cfg); err != nil {
		return EvaluationResult{}, err
	}
	spendable := SpendableCredits(cfg)
	base := EvaluationResult{
		SpendableMicroCreds: spendable,
		QuarantinedCreds:    cfg.QuarantinedMicroCredits,
	}

	if !cfg.DefaultEnabled {
		base.State = "disabled_by_default"
		base.Reason = "autonomous OpenLife mode is deny-by-default; opt in explicitly"
		return base, nil
	}

	switch action {
	case ActionCaptchaEncounter:
		base.State = "paused_needs_human"
		base.Reason = "CAPTCHA/anti-bot gate encountered; honest refusal, never bypass"
		base.RequiresHuman = true
		return base, nil
	case ActionUnsolicitedToken:
		base.State = "unsolicited_quarantined"
		base.Reason = "unsolicited token/memecoin quarantined outside spendable balance; requires human MPA review"
		base.RequiresHuman = true
		return base, nil
	case ActionOneWayDoor:
		if !cfg.HumanMpaApproved {
			base.State = "paused_one_way_door"
			base.Reason = "irreversible external action blocked until human MPA approval"
			base.RequiresHuman = true
			return base, nil
		}
		base.Allowed = true
		base.State = "approved_one_way_door"
		base.Reason = "human MPA approval verified"
		return base, nil
	}

	if spendable <= 0 {
		base.State = "stopped_budget_exhausted"
		base.Reason = "spendable budget exhausted (quarantined unsolicited tokens excluded); stop mode active"
		return base, nil
	}

	switch action {
	case ActionIdleWake:
		if !cfg.MemorySnapshotSaved {
			base.State = "blocked_missing_memory_snapshot"
			base.Reason = "cross-session compact memory snapshot required before adaptive sleep/wake"
			return base, nil
		}
		if cfg.WakesLastHour >= cfg.MaxWakesPerHour {
			base.State = "rate_limited_wake"
			base.Reason = "hourly wake cap reached; preventing idle polling burn"
			base.NextWakeDelaySec = MaxAdaptiveWakeSec
			return base, nil
		}
		base.Allowed = true
		base.State = "running_bounded"
		base.Reason = "adaptive wake permitted"
		base.NextWakeDelaySec = ComputeAdaptiveWakeDelaySec(cfg.ConsecutiveIdleWakes)
		return base, nil

	case ActionPublishOutbound:
		if cfg.PostsLast24h >= cfg.MaxPostsPerDay {
			base.State = "rate_limited_anti_slop"
			base.Reason = "daily outbound publish cap reached (anti-slop protection)"
			return base, nil
		}
		base.Allowed = true
		base.State = "running_bounded"
		base.Reason = "outbound publish within daily anti-slop quota"
		return base, nil

	case ActionHirePeerQuote:
		if quote == nil {
			return base, errors.New("quote required for hire_peer_quote")
		}
		if !quote.QuoteOnly {
			base.State = "blocked_auto_settlement"
			base.Reason = "only quote-only escrow offers are allowed until settlement ledger review"
			return base, nil
		}
		if strings.TrimSpace(quote.HirerID) == "" || strings.TrimSpace(quote.WorkerID) == "" || quote.HirerID == quote.WorkerID {
			return base, errors.New("distinct non-empty hirer_id and worker_id required")
		}
		if len(quote.DeliverableHash) < 16 {
			return base, errors.New("deliverable_hash required (min 16 chars)")
		}
		if quote.AmountMicroCreds <= 0 || quote.AmountMicroCreds > MaxEscrowMicroCredits {
			return base, fmt.Errorf("amount_micro_credits must be in 1..%d", MaxEscrowMicroCredits)
		}
		if quote.AmountMicroCreds > spendable {
			base.State = "insufficient_earned_budget"
			base.Reason = "escrow quote exceeds spendable (non-quarantined) budget"
			return base, nil
		}
		if quote.ExpiresAtUnix <= now.Unix() {
			return base, errors.New("quote already expired")
		}
		base.Allowed = true
		base.State = "quote_accepted_escrow_pending"
		base.Reason = "bounded quote-only agent-to-agent hire validated"
		return base, nil

	default:
		return base, fmt.Errorf("unknown action %q", action)
	}
}
