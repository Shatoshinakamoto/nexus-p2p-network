// File: internal/gateway/decentralized_discovery_escalation_test.go
// Purpose: behavioural tests for the failsafe discovery escalation engine, including the security
//
//	properties: a policy-forbidden tier is never selected, missing/erroring/panicking/timing-out
//	probes fail closed, and the walk is bounded in time and selects decentralized-first.
package gateway

import (
	"context"
	"testing"
	"time"
)

// fixedClock returns a Now function advancing by a fixed step on each call, for deterministic
// deadline tests without real sleeps.
func fixedClock(start time.Time, step time.Duration) func() time.Time {
	t := start
	first := true
	return func() time.Time {
		if first {
			first = false
			return t
		}
		t = t.Add(step)
		return t
	}
}

func fullyOpenPolicy() MutualDiscoveryPolicy {
	return MutualDiscoveryPolicy{
		AllowDecentralizedDiscovery: true,
		AllowCentralizedDiscovery:   true,
		CentralAdvertisesToMesh:     true,
		MeshDiscoversCentral:        true,
	}
}

func TestEscalateSelectsFirstDecentralizedTier(t *testing.T) {
	probes := map[DiscoveryTier]TierProbe{
		TierDecentralizedDHT: StaticProbe(true, 5*time.Millisecond, "ok"),
		TierLanMdns:          StaticProbe(true, 1*time.Millisecond, "ok"),
	}
	res := EscalateDiscovery(context.Background(), fullyOpenPolicy(), probes, EscalationOptions{})
	if !res.Found || res.Selected != TierDecentralizedDHT {
		t.Fatalf("want DHT selected, got found=%v selected=%q", res.Found, res.Selected)
	}
	// Decentralized-first: it must stop at the first answer, not probe LAN too.
	if len(res.Steps) != 1 {
		t.Fatalf("want exactly 1 step before success, got %d: %+v", len(res.Steps), res.Steps)
	}
}

func TestEscalatePastUnavailableToNextTier(t *testing.T) {
	probes := map[DiscoveryTier]TierProbe{
		TierDecentralizedDHT: StaticProbe(false, 2*time.Millisecond, "no bootstrap peers"),
		TierLanMdns:          StaticProbe(false, 2*time.Millisecond, "no responders"),
		TierPublicStun:       StaticProbe(true, 3*time.Millisecond, "ok"),
	}
	res := EscalateDiscovery(context.Background(), fullyOpenPolicy(), probes, EscalationOptions{})
	if !res.Found || res.Selected != TierPublicStun {
		t.Fatalf("want STUN selected after two failures, got found=%v selected=%q", res.Found, res.Selected)
	}
	if len(res.Steps) != 3 {
		t.Fatalf("want 3 steps (DHT, LAN, STUN), got %d", len(res.Steps))
	}
}

func TestEscalateNeverSelectsPolicyForbiddenTier(t *testing.T) {
	// Decentralized is OFF; only centralized is permitted. A DHT probe that would answer must be
	// ignored, because the policy forbids the decentralized tiers (CWE-285/862).
	pol := MutualDiscoveryPolicy{
		AllowDecentralizedDiscovery: false,
		AllowCentralizedDiscovery:   true,
	}
	probes := map[DiscoveryTier]TierProbe{
		TierDecentralizedDHT:      StaticProbe(true, 1*time.Millisecond, "ok"), // would answer, but forbidden
		TierStaticCentralFallback: StaticProbe(true, 4*time.Millisecond, "ok"),
	}
	res := EscalateDiscovery(context.Background(), pol, probes, EscalationOptions{})
	if !res.Found || res.Selected != TierStaticCentralFallback {
		t.Fatalf("want static-central selected, got found=%v selected=%q", res.Found, res.Selected)
	}
	for _, s := range res.Steps {
		if s.Tier == TierDecentralizedDHT {
			t.Fatalf("policy-forbidden DHT tier was considered: %+v", s)
		}
	}
}

func TestMeshDiscoveredCentralRequiresFullMutualOptIn(t *testing.T) {
	// MeshDiscoveredCentral needs all four booleans; drop one and it must not be selected even when
	// its probe answers and nothing else does.
	pol := MutualDiscoveryPolicy{
		AllowDecentralizedDiscovery: true,
		AllowCentralizedDiscovery:   true,
		CentralAdvertisesToMesh:     true,
		MeshDiscoversCentral:        false, // missing leg of the mutual handshake
	}
	probes := map[DiscoveryTier]TierProbe{
		TierDecentralizedDHT:      StaticProbe(false, 1*time.Millisecond, "down"),
		TierLanMdns:               StaticProbe(false, 1*time.Millisecond, "down"),
		TierPublicStun:            StaticProbe(false, 1*time.Millisecond, "down"),
		TierMeshDiscoveredCentral: StaticProbe(true, 1*time.Millisecond, "ok"), // answers, but not fully opted in
	}
	res := EscalateDiscovery(context.Background(), pol, probes, EscalationOptions{})
	if res.Found {
		t.Fatalf("mesh-discovered-central must not be selected without full mutual opt-in, got %q", res.Selected)
	}
	if !res.Exhausted {
		t.Fatalf("want exhausted when no permitted tier answers, got %+v", res)
	}
	for _, s := range res.Steps {
		if s.Tier == TierMeshDiscoveredCentral && s.Probed {
			t.Fatalf("mesh-central tier should have been excluded by policy, not probed: %+v", s)
		}
	}
}

func TestNoProbeFailsClosed(t *testing.T) {
	// Policy permits DHT, but no probe is registered for it: it must be treated as unavailable, not
	// assumed reachable (the old hard-coded "true" bug).
	probes := map[DiscoveryTier]TierProbe{
		TierPublicStun: StaticProbe(true, 1*time.Millisecond, "ok"),
	}
	res := EscalateDiscovery(context.Background(), fullyOpenPolicy(), probes, EscalationOptions{})
	if !res.Found || res.Selected != TierPublicStun {
		t.Fatalf("want STUN (the only probed+available tier), got found=%v selected=%q", res.Found, res.Selected)
	}
	// DHT and LAN have no probe => must not appear as probed/available steps.
	for _, s := range res.Steps {
		if (s.Tier == TierDecentralizedDHT || s.Tier == TierLanMdns) && s.Available {
			t.Fatalf("unprobed tier reported available: %+v", s)
		}
	}
}

func TestProbePanicIsContainedAndUnavailable(t *testing.T) {
	probes := map[DiscoveryTier]TierProbe{
		TierDecentralizedDHT: func(ctx context.Context) ProbeResult { panic("boom") },
		TierLanMdns:          StaticProbe(true, 1*time.Millisecond, "ok"),
	}
	res := EscalateDiscovery(context.Background(), fullyOpenPolicy(), probes, EscalationOptions{})
	if !res.Found || res.Selected != TierLanMdns {
		t.Fatalf("panic should fail closed and escalate to LAN, got found=%v selected=%q", res.Found, res.Selected)
	}
	if res.Steps[0].Tier != TierDecentralizedDHT || res.Steps[0].Available {
		t.Fatalf("panicking DHT probe must record unavailable, got %+v", res.Steps[0])
	}
}

func TestProbeTimeoutIsUnavailable(t *testing.T) {
	// A probe that blocks until ctx is cancelled must come back unavailable within the per-tier
	// timeout, and the walk must escalate.
	slow := func(ctx context.Context) ProbeResult {
		<-ctx.Done()
		return ProbeResult{Available: false, Reason: "timeout"}
	}
	probes := map[DiscoveryTier]TierProbe{
		TierDecentralizedDHT: slow,
		TierLanMdns:          StaticProbe(true, 1*time.Millisecond, "ok"),
	}
	start := time.Now()
	res := EscalateDiscovery(context.Background(), fullyOpenPolicy(), probes, EscalationOptions{
		PerTierTimeout:  60 * time.Millisecond,
		OverallDeadline: 5 * time.Second,
	})
	elapsed := time.Since(start)
	if !res.Found || res.Selected != TierLanMdns {
		t.Fatalf("want escalate to LAN after DHT timeout, got found=%v selected=%q", res.Found, res.Selected)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("per-tier timeout not honoured, took %v", elapsed)
	}
}

func TestOverallDeadlineStopsWalk(t *testing.T) {
	// With an injected clock that jumps past the overall deadline after the first probe, later tiers
	// must be recorded as skipped (not probed) and DeadlineHit set.
	probes := map[DiscoveryTier]TierProbe{
		TierDecentralizedDHT: StaticProbe(false, 1*time.Millisecond, "down"),
		TierLanMdns:          StaticProbe(true, 1*time.Millisecond, "ok"),
		TierPublicStun:       StaticProbe(true, 1*time.Millisecond, "ok"),
	}
	base := time.Unix(1_700_000_000, 0)
	res := EscalateDiscovery(context.Background(), fullyOpenPolicy(), probes, EscalationOptions{
		PerTierTimeout:  50 * time.Millisecond,
		OverallDeadline: 50 * time.Millisecond,
		Now:             fixedClock(base, 1*time.Second), // 2nd Now() call is already +1s > deadline
	})
	if res.Found {
		t.Fatalf("deadline should stop the walk before any tier answers, got selected=%q", res.Selected)
	}
	if !res.DeadlineHit {
		t.Fatalf("want DeadlineHit set, got %+v", res)
	}
	skipped := 0
	for _, s := range res.Steps {
		if !s.Probed {
			skipped++
		}
	}
	if skipped == 0 {
		t.Fatalf("want at least one skipped tier after deadline, got %+v", res.Steps)
	}
}

func TestExhaustedWhenNothingAnswers(t *testing.T) {
	probes := map[DiscoveryTier]TierProbe{
		TierDecentralizedDHT:      StaticProbe(false, 1*time.Millisecond, "down"),
		TierLanMdns:               StaticProbe(false, 1*time.Millisecond, "down"),
		TierPublicStun:            StaticProbe(false, 1*time.Millisecond, "down"),
		TierStaticCentralFallback: StaticProbe(false, 1*time.Millisecond, "down"),
	}
	res := EscalateDiscovery(context.Background(), fullyOpenPolicy(), probes, EscalationOptions{})
	if res.Found || res.Selected != "" {
		t.Fatalf("want fail-closed empty selection, got found=%v selected=%q", res.Found, res.Selected)
	}
	if !res.Exhausted || res.DeadlineHit {
		t.Fatalf("want Exhausted and not DeadlineHit, got %+v", res)
	}
}

func TestOptionClampingBoundsDurations(t *testing.T) {
	// Zero and out-of-range options must clamp, never panic or run unbounded.
	for _, o := range []EscalationOptions{
		{},
		{PerTierTimeout: -1, OverallDeadline: -1},
		{PerTierTimeout: time.Hour, OverallDeadline: time.Nanosecond},
	} {
		perTier, overall, now := o.clampDurations()
		if perTier < minPerTierTimeout || perTier > maxPerTierTimeout {
			t.Fatalf("perTier out of bounds: %v", perTier)
		}
		if overall < perTier || overall > maxOverallDeadline {
			t.Fatalf("overall out of bounds: %v (perTier %v)", overall, perTier)
		}
		if now == nil {
			t.Fatalf("now must default to a clock")
		}
	}
}

func TestReasonIsClamped(t *testing.T) {
	long := make([]byte, maxReasonLen+50)
	for i := range long {
		long[i] = 'x'
	}
	probes := map[DiscoveryTier]TierProbe{
		TierDecentralizedDHT: StaticProbe(true, 0, string(long)),
	}
	res := EscalateDiscovery(context.Background(), fullyOpenPolicy(), probes, EscalationOptions{})
	if !res.Found {
		t.Fatalf("expected selection")
	}
	if len(res.Steps[0].Reason) > maxReasonLen {
		t.Fatalf("reason not clamped: len=%d", len(res.Steps[0].Reason))
	}
}
