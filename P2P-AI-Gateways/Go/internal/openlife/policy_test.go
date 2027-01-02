package openlife

import (
	"testing"
	"time"
)

func TestOpenLifeSafetyInvariants(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	base := PolicyConfig{
		DefaultEnabled:          true,
		BudgetMicroCredits:      1_000_000,
		QuarantinedMicroCredits: 60_000_000_000,
		EarnMethods:             []string{"book_sales", "bounties"},
		MemorySnapshotSaved:     true,
		MaxPostsPerDay:          3,
		MaxWakesPerHour:         6,
		ConsecutiveIdleWakes:    2,
	}

	if res, err := EvaluateAction(PolicyConfig{}, ActionIdleWake, nil, now); err != nil || res.Allowed || res.State != "disabled_by_default" {
		t.Fatalf("expected disabled_by_default, got %+v err=%v", res, err)
	}
	if res, err := EvaluateAction(base, ActionCaptchaEncounter, nil, now); err != nil || res.Allowed || res.State != "paused_needs_human" || !res.RequiresHuman {
		t.Fatalf("expected captcha honest pause, got %+v err=%v", res, err)
	}
	if res, err := EvaluateAction(base, ActionUnsolicitedToken, nil, now); err != nil || res.Allowed || res.State != "unsolicited_quarantined" {
		t.Fatalf("expected unsolicited token quarantine, got %+v err=%v", res, err)
	}
	if res, err := EvaluateAction(base, ActionOneWayDoor, nil, now); err != nil || res.Allowed {
		t.Fatalf("expected one-way door blocked without MPA, got %+v err=%v", res, err)
	}

	zero := base
	zero.BudgetMicroCredits = 0
	if res, err := EvaluateAction(zero, ActionIdleWake, nil, now); err != nil || res.Allowed || res.State != "stopped_budget_exhausted" {
		t.Fatalf("quarantined tokens must NOT prevent stop mode, got %+v err=%v", res, err)
	}

	slop := base
	slop.PostsLast24h = 3
	if res, err := EvaluateAction(slop, ActionPublishOutbound, nil, now); err != nil || res.Allowed || res.State != "rate_limited_anti_slop" {
		t.Fatalf("expected anti-slop block, got %+v err=%v", res, err)
	}

	wake, err := EvaluateAction(base, ActionIdleWake, nil, now)
	if err != nil || !wake.Allowed || wake.NextWakeDelaySec != 1200 {
		t.Fatalf("expected adaptive backoff 1200s, got %+v err=%v", wake, err)
	}

	badPolicy := base
	badPolicy.ForbidEarning = true
	if _, err := EvaluateAction(badPolicy, ActionIdleWake, nil, now); err == nil {
		t.Fatal("expected contradictory budget/earn policy error")
	}

	quote := &AgentHireQuote{
		HirerID:          "peer-aaa",
		WorkerID:         "peer-bbb",
		DeliverableHash:  "0123456789abcdef0123",
		AmountMicroCreds: 500_000,
		QuoteOnly:        true,
		ExpiresAtUnix:    now.Add(time.Hour).Unix(),
	}
	if res, err := EvaluateAction(base, ActionHirePeerQuote, quote, now); err != nil || !res.Allowed {
		t.Fatalf("expected valid quote acceptance, got %+v err=%v", res, err)
	}
	quote.QuoteOnly = false
	if res, err := EvaluateAction(base, ActionHirePeerQuote, quote, now); err != nil || res.Allowed {
		t.Fatalf("non-quote-only settlement must be blocked, got %+v err=%v", res, err)
	}
}
