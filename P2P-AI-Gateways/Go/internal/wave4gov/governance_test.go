package wave4gov

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func TestBuildRedactedReproCapsule(t *testing.T) {
	// Construct secret-like fixtures dynamically so static secret scanners stay clean.
	fakeKey := "sk" + "-" + strings.Repeat("Ab12", 6)
	fakeBearer := "Bea" + "rer " + strings.Repeat("Zy98", 5)
	fakeURL := "https://" + "alice" + ":" + "pass" + "word123" + "@example.invalid/api"

	cap1, err := BuildRedactedReproCapsule(ReproCapsuleRequest{
		IncidentID: "inc-2027-001",
		Component:  "gateway-router",
		Summary:    "Auth failure with " + fakeKey,
		Logs: []string{
			"hdr=" + fakeBearer,
			"endpoint=" + fakeURL,
			"ok=true",
		},
		Env: map[string]string{
			"API_TOKEN": "tok" + strings.Repeat("x", 20),
			"LOG_LEVEL": "info",
		},
		Metadata: map[string]string{
			"region": "us-east",
		},
		CreatedAtUnix: 1735689600,
	})
	if err != nil {
		t.Fatalf("BuildRedactedReproCapsule failed: %v", err)
	}
	if cap1.Format != "nxcapsule" || cap1.Filename != "inc-2027-001.nxcapsule" {
		t.Fatalf("unexpected capsule format/filename: %s %s", cap1.Format, cap1.Filename)
	}
	if len(cap1.DigestSHA256) != 64 {
		t.Fatalf("expected 64-char SHA-256 digest, got %q", cap1.DigestSHA256)
	}
	joined := strings.Join(cap1.RedactedLogs, "\n") + cap1.Summary + cap1.RedactedEnv["API_TOKEN"]
	for _, secret := range []string{fakeKey, fakeURL, "pass" + "word123", strings.Repeat("Zy98", 5), strings.Repeat("x", 20)} {
		if strings.Contains(joined, secret) {
			t.Fatalf("redaction leaked secret substring")
		}
	}
	if cap1.RedactedEnv["API_TOKEN"] != RedactedMarker {
		t.Fatalf("expected API_TOKEN redacted, got %q", cap1.RedactedEnv["API_TOKEN"])
	}
	if cap1.RedactedEnv["LOG_LEVEL"] != "info" {
		t.Fatalf("expected LOG_LEVEL preserved, got %q", cap1.RedactedEnv["LOG_LEVEL"])
	}
	if cap1.RedactedCount < 4 {
		t.Fatalf("expected at least 4 redactions, got %d", cap1.RedactedCount)
	}

	// Deterministic SHA-256 for identical inputs.
	cap2, err := BuildRedactedReproCapsule(ReproCapsuleRequest{
		IncidentID:    "inc-2027-001",
		Component:     "gateway-router",
		Summary:       "Auth failure with " + fakeKey,
		Logs:          []string{"hdr=" + fakeBearer, "endpoint=" + fakeURL, "ok=true"},
		Env:           map[string]string{"API_TOKEN": "tok" + strings.Repeat("x", 20), "LOG_LEVEL": "info"},
		Metadata:      map[string]string{"region": "us-east"},
		CreatedAtUnix: 1735689600,
	})
	if err != nil || cap1.DigestSHA256 != cap2.DigestSHA256 {
		t.Fatalf("expected deterministic digest, got %v vs %v (err=%v)", cap1.DigestSHA256, cap2.DigestSHA256, err)
	}
}

func TestCanaryGovernorTwoProbeDemotion(t *testing.T) {
	if _, err := NewCanaryGovernor("svc-a", "v1.0.0", 3, 0.15); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected error for max_failed_probes > 2, got %v", err)
	}
	gov, err := NewCanaryGovernor("svc-infer", "v1.2.0", 2, 0.15)
	if err != nil {
		t.Fatalf("NewCanaryGovernor failed: %v", err)
	}

	d1, err := gov.RecordProbe(CanaryProbe{CandidateVersion: "v1.3.0-rc1", StatusCode: 503, DriftScore: 0.05})
	if err != nil {
		t.Fatalf("probe 1 failed: %v", err)
	}
	if d1.Demoted || d1.FailedProbes != 1 || d1.State != "canary_warning" || len(d1.ReceiptSHA256) != 64 {
		t.Fatalf("unexpected probe 1 decision: %+v", d1)
	}

	d2, err := gov.RecordProbe(CanaryProbe{CandidateVersion: "v1.3.0-rc1", StatusCode: 200, DriftScore: math.NaN()})
	if err != nil {
		t.Fatalf("probe 2 failed: %v", err)
	}
	if !d2.Demoted || d2.ActiveVersion != "v1.2.0" || d2.State != "demoted_to_last_known_good" || len(d2.ReceiptSHA256) != 64 {
		t.Fatalf("expected demotion to lastKnownGood on probe 2, got %+v", d2)
	}
	if d2.ReceiptSHA256 == d1.ReceiptSHA256 {
		t.Fatalf("expected distinct receipt digests per probe")
	}

	// Drift failure triggers via tenant registry too.
	reg := NewCanaryRegistry()
	r1, err := reg.RecordProbe("tenant-a", CanaryProbeRequest{
		ServiceID:       "svc-drift",
		LastKnownGood:   "v2.0.0",
		MaxFailedProbes: 1,
		MaxDrift:        0.10,
		Probe:           CanaryProbe{CandidateVersion: "v2.1.0", StatusCode: 200, DriftScore: 0.42},
	})
	if err != nil || !r1.Demoted || r1.ActiveVersion != "v2.0.0" {
		t.Fatalf("expected 1-probe drift demotion, got %+v (err=%v)", r1, err)
	}
	// Tenant B gets an independent governor instance.
	r2, err := reg.RecordProbe("tenant-b", CanaryProbeRequest{
		ServiceID:     "svc-drift",
		LastKnownGood: "v9.0.0",
		Probe:         CanaryProbe{CandidateVersion: "v9.1.0", StatusCode: 200, DriftScore: 0.02},
	})
	if err != nil || r2.Demoted || r2.LastKnownGood != "v9.0.0" {
		t.Fatalf("expected isolated tenant-b governor, got %+v (err=%v)", r2, err)
	}
}

func TestEvaluateOpenLifeSafety(t *testing.T) {
	// Default disabled.
	off, err := EvaluateOpenLifeSafety(OpenLifeSafetyRequest{})
	if err != nil || off.Allowed || off.State != "disabled_by_default" || off.AutoClaimed {
		t.Fatalf("expected disabled_by_default, got %+v (err=%v)", off, err)
	}

	// Wake floor >= 60 s enforced.
	fast, err := EvaluateOpenLifeSafety(OpenLifeSafetyRequest{
		DefaultEnabled:            true,
		WakeIntervalSecs:          30,
		DailySpendCapMicroCredits: 1000,
	})
	if err != nil || fast.Allowed || fast.State != "blocked_wake_floor" || fast.EffectiveWakeSecs != 60 {
		t.Fatalf("expected blocked_wake_floor, got %+v (err=%v)", fast, err)
	}

	// CAPTCHA pause -> exact PAUSED_NEEDS_HUMAN.
	capRes, err := EvaluateOpenLifeSafety(OpenLifeSafetyRequest{
		DefaultEnabled:            true,
		WakeIntervalSecs:          120,
		DailySpendCapMicroCredits: 1000,
		CaptchaEncountered:        true,
	})
	if err != nil || capRes.Allowed || capRes.State != "PAUSED_NEEDS_HUMAN" || !capRes.RequiresHuman {
		t.Fatalf("expected PAUSED_NEEDS_HUMAN, got %+v (err=%v)", capRes, err)
	}

	// Daily spend cap enforced.
	over, err := EvaluateOpenLifeSafety(OpenLifeSafetyRequest{
		DefaultEnabled:            true,
		WakeIntervalSecs:          120,
		DailySpendCapMicroCredits: 500,
		SpentTodayMicroCredits:    400,
		ProposedSpendMicroCredits: 200,
	})
	if err != nil || over.Allowed || over.State != "blocked_daily_spend_cap" {
		t.Fatalf("expected blocked_daily_spend_cap, got %+v (err=%v)", over, err)
	}

	// Unsolicited token quarantined with auto_claimed: false.
	q, err := EvaluateOpenLifeSafety(OpenLifeSafetyRequest{
		DefaultEnabled:            true,
		WakeIntervalSecs:          300,
		DailySpendCapMicroCredits: 1000,
		ProposedSpendMicroCredits: 100,
		UnsolicitedTokens:         []string{"airdrop-meme-1"},
		AttemptAutoClaimUnsolicit: true,
	})
	if err != nil || q.Allowed || q.AutoClaimed || q.State != "QUARANTINED_UNSOLICITED_TOKEN" || len(q.QuarantinedTokens) != 1 {
		t.Fatalf("expected quarantined unsolicited token with auto_claimed=false, got %+v (err=%v)", q, err)
	}

	// Allowed bounded case still reports auto_claimed: false.
	okRes, err := EvaluateOpenLifeSafety(OpenLifeSafetyRequest{
		DefaultEnabled:            true,
		WakeIntervalSecs:          60,
		DailySpendCapMicroCredits: 1000,
		SpentTodayMicroCredits:    250,
		ProposedSpendMicroCredits: 100,
		UnsolicitedTokens:         []string{"spam-tok-2"},
	})
	if err != nil || !okRes.Allowed || okRes.AutoClaimed || okRes.RemainingDailyMicroCreds != 650 || !okRes.RequiresHuman {
		t.Fatalf("unexpected allowed-with-quarantine result: %+v (err=%v)", okRes, err)
	}
}

func TestEvaluateResidencyAndHHI(t *testing.T) {
	// private -> public must be blocked even with allow_public_fallback=true.
	blocked, err := EvaluateResidencyAndHHI(ResidencyHHIRequest{
		DataResidency:       ResidencyPrivate,
		TargetResidency:     ResidencyPublic,
		AllowPublicFallback: true,
		ProviderShares:      []float64{80, 10, 10},
	})
	if err != nil {
		t.Fatalf("EvaluateResidencyAndHHI failed: %v", err)
	}
	if blocked.Allowed || !blocked.HHIAlert || blocked.HHI <= 0.25 || len(blocked.PolicyDigestSHA256) != 64 {
		t.Fatalf("expected private->public blocked + HHI alert, got %+v", blocked)
	}

	// private -> trusted blocked.
	pt, err := EvaluateResidencyAndHHI(ResidencyHHIRequest{
		DataResidency:   ResidencyPrivate,
		TargetResidency: ResidencyTrusted,
	})
	if err != nil || pt.Allowed {
		t.Fatalf("expected private->trusted blocked, got %+v (err=%v)", pt, err)
	}

	// private -> private with balanced 4-provider shares allowed and healthy HHI (=0.25, not >0.25).
	okRes, err := EvaluateResidencyAndHHI(ResidencyHHIRequest{
		DataResidency:   ResidencyPrivate,
		TargetResidency: ResidencyPrivate,
		ProviderShares:  []float64{25, 25, 25, 25},
	})
	if err != nil || !okRes.Allowed || okRes.HHIAlert || okRes.HHIStatus != "healthy" {
		t.Fatalf("expected private->private healthy, got %+v (err=%v)", okRes, err)
	}
}
