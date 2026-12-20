// File: internal/gateway/decentralized_discovery_escalation.go
// Purpose: real probe-and-escalation engine for the 5-tier decentralized-first failsafe discovery
//
//	chain. It replaces the placeholder in the mesh-discovery API, which declared every tier
//	available with a hard-coded `map[DiscoveryTier]bool{...: true}` and never probed or escalated
//	anything (audit finding: "5-Tier-Failsafe-Escalation" was a STUB — the API reported every tier
//	as available and nothing probed or escalated). This file supplies the missing mechanism: given
//	per-tier liveness probes it walks the policy-PERMITTED chain in decentralized-first order and
//	selects the first tier that actually answers, fully bounded and fail-closed.
//
// Where it fits: package `gateway`, alongside decentralized_discovery_failsafe.go (which owns the
//
//	tier constants, the MutualDiscoveryPolicy and the policy filter ResolveFailsafeDiscoveryChain).
//	This engine REUSES that filter, so escalation can never reach a tier the mutual opt-in policy
//	forbids. Concrete transport probes (DHT ping, mDNS query, STUN binding) are injected by the
//	caller; the real transports are separate/larger work (P01), so this file is the escalation
//	mechanism, not the transports themselves.
//
// Inputs / outputs / trust boundaries: callers pass a MutualDiscoveryPolicy (owner/operator opt-in
//
//	state) and a map of per-tier probe functions. A probe reaches out to an untrusted network tier,
//	so a probe may hang, error, or panic; this engine treats all three as "tier unavailable" and
//	keeps the overall walk bounded in time and in work.
//
// Security controls:
//   - Authorization gate (CWE-285/862, NIST AC-3): the walk only ever considers tiers returned by
//     ResolveFailsafeDiscoveryChain(pol, ...), so a policy-forbidden centralized tier can never be
//     selected even if a probe for it is supplied and answers.
//   - Fail-closed selection (NIST SI-13): a tier with no probe, a probe that errors, times out, or
//     panics, is treated as unavailable; when no permitted tier answers the result selects nothing
//     (empty tier) rather than defaulting to a central fallback.
//   - Resource bounds (CWE-400/770/835): each probe runs under a per-tier timeout and the whole walk
//     under an overall deadline; probes run sequentially (no unbounded goroutine fan-out); at most
//     the five fixed tiers are probed.
//   - Panic containment (CWE-248): a probe panic is recovered and recorded as unavailable, never
//     crashing the gateway.
//   - No sensitive data in traces (CWE-200/532): probe Reason strings are clamped and are expected
//     to carry only short, non-sensitive status text; this engine adds no addresses or secrets.
//
// Dependencies: Go standard library only (context, time) — no new third-party dependency, matching
//
//	the minimise-dependencies rule.
package gateway

import (
	"context"
	"time"
)

// Bounds for the escalation walk. These cap caller-supplied durations so a misconfiguration cannot
// turn into an unbounded wait (CWE-400) or a busy spin.
const (
	// minPerTierTimeout is the floor for a single tier probe; below this a probe cannot do useful
	// network work and the value is almost certainly a mistake.
	minPerTierTimeout = 50 * time.Millisecond
	// maxPerTierTimeout caps a single probe so one slow tier cannot stall the chain.
	maxPerTierTimeout = 30 * time.Second
	// defaultPerTierTimeout is used when the caller leaves PerTierTimeout zero.
	defaultPerTierTimeout = 2 * time.Second
	// maxOverallDeadline caps the whole walk regardless of per-tier timeouts.
	maxOverallDeadline = 120 * time.Second
	// defaultOverallDeadline is used when the caller leaves OverallDeadline zero.
	defaultOverallDeadline = 10 * time.Second
	// maxReasonLen clamps a probe's Reason so an oversized or hostile string cannot bloat a trace
	// (CWE-400); traces are for operators, not a data channel.
	maxReasonLen = 200
)

// ProbeResult is the outcome of checking one discovery tier's live reachability.
//
// Security: Reason must be short, non-sensitive status text (no addresses, tokens or secrets);
// EscalateDiscovery clamps it to maxReasonLen defensively (CWE-200).
type ProbeResult struct {
	Available bool   // true only when the tier actually answered
	LatencyMs int64  // round-trip or probe duration in milliseconds (>= 0)
	Reason    string // short status, e.g. "ok", "timeout", "no bootstrap peers"
}

// TierProbe checks whether a single discovery tier is reachable right now.
//
// Preconditions / contract for implementations:
//   - MUST honour ctx: return promptly when ctx is cancelled or its deadline passes.
//   - SHOULD NOT panic for control flow; a panic is recovered by the engine and treated as
//     unavailable (fail-closed), but relying on that is poor form.
//   - MUST NOT block past the context deadline doing cleanup that matters to the result.
//
// Security: a probe talks to an untrusted network tier; it must not leak secrets into Reason and
// must not assume it is trusted by the peer it probes.
type TierProbe func(ctx context.Context) ProbeResult

// EscalationOptions bounds the escalation walk. Zero values select safe defaults; out-of-range
// values are clamped rather than rejected, so a caller can never accidentally request an unbounded
// or zero-length wait (CWE-400).
type EscalationOptions struct {
	// PerTierTimeout bounds a single probe. Zero => defaultPerTierTimeout; clamped to
	// [minPerTierTimeout, maxPerTierTimeout].
	PerTierTimeout time.Duration
	// OverallDeadline bounds the whole walk. Zero => defaultOverallDeadline; clamped to
	// [PerTierTimeout, maxOverallDeadline].
	OverallDeadline time.Duration
	// Now is an injectable clock for deterministic tests. Zero => time.Now.
	Now func() time.Time
}

// EscalationStep records one tier considered during the walk, for an operator-facing trace.
type EscalationStep struct {
	Tier      DiscoveryTier `json:"tier"`
	Probed    bool          `json:"probed"`    // false => skipped (deadline hit before probing)
	Available bool          `json:"available"` // true only on a successful probe
	LatencyMs int64         `json:"latency_ms"`
	Reason    string        `json:"reason"`
}

// EscalationResult is the outcome of walking the permitted chain.
//
// Security: Found==false with Selected=="" is the fail-closed outcome — the caller MUST NOT fall
// back to any tier on its own, because any tier the policy permitted has already been considered.
type EscalationResult struct {
	Selected    DiscoveryTier    `json:"selected"`     // "" when no permitted tier answered
	Found       bool             `json:"found"`        // true iff a permitted tier answered
	Steps       []EscalationStep `json:"steps"`        // ordered trace of tiers considered
	Exhausted   bool             `json:"exhausted"`    // walked every permitted tier, none answered
	DeadlineHit bool             `json:"deadline_hit"` // the overall deadline stopped the walk early
}

// clampDurations normalises caller options to safe, bounded values.
func (o EscalationOptions) clampDurations() (perTier, overall time.Duration, now func() time.Time) {
	perTier = o.PerTierTimeout
	if perTier <= 0 {
		perTier = defaultPerTierTimeout
	}
	// SECURITY: clamp a single probe timeout so one tier cannot stall the chain (CWE-400).
	if perTier < minPerTierTimeout {
		perTier = minPerTierTimeout
	}
	if perTier > maxPerTierTimeout {
		perTier = maxPerTierTimeout
	}
	overall = o.OverallDeadline
	if overall <= 0 {
		overall = defaultOverallDeadline
	}
	// The overall deadline must be at least one per-tier timeout, else the first probe could be cut
	// off before it can finish; and it is capped so the whole call is bounded (CWE-400).
	if overall < perTier {
		overall = perTier
	}
	if overall > maxOverallDeadline {
		overall = maxOverallDeadline
	}
	now = o.Now
	if now == nil {
		now = time.Now
	}
	return perTier, overall, now
}

// clampReason defensively truncates a probe-supplied status string (CWE-200/400). It never includes
// caller data beyond this bounded, operator-facing field.
func clampReason(s string) string {
	if len(s) <= maxReasonLen {
		return s
	}
	return s[:maxReasonLen]
}

// runTierProbe executes one probe under a bounded context, recovering a panic as unavailable
// (fail-closed, CWE-248). It returns the result; it never panics.
func runTierProbe(parent context.Context, probe TierProbe, perTier time.Duration) (res ProbeResult) {
	// SECURITY: fail closed — if anything below goes wrong, the default zero value is
	// {Available:false}, i.e. the tier is treated as unavailable.
	defer func() {
		if r := recover(); r != nil {
			// SECURITY: a probe panic must not crash the gateway and must not count as available
			// (CWE-248, NIST SI-13 fail-safe). We record a generic reason, never the panic value,
			// to avoid leaking internal detail into an operator trace (CWE-209/200).
			res = ProbeResult{Available: false, Reason: "probe panicked"}
		}
	}()
	// SECURITY: bound a single probe in time so one hung tier cannot stall escalation (CWE-400).
	ctx, cancel := context.WithTimeout(parent, perTier)
	defer cancel()
	res = probe(ctx)
	res.Reason = clampReason(res.Reason)
	if res.LatencyMs < 0 {
		res.LatencyMs = 0
	}
	return res
}

// EscalateDiscovery walks the policy-permitted discovery tiers in decentralized-first order and
// selects the first tier whose probe reports it reachable. It is the real replacement for the
// hard-coded "every tier available" map in the mesh-discovery API.
//
// Parameters:
//   - ctx: cancellation/deadline from the caller; honoured in addition to OverallDeadline.
//   - pol: the mutual opt-in policy; only tiers it permits are ever considered.
//   - probes: per-tier liveness probes. A tier with no probe is treated as not reachable
//     (fail-closed) — the engine never claims a tier available without probing it.
//   - opts: bounds and an injectable clock (all optional; see EscalationOptions).
//
// Returns an EscalationResult whose Selected is the chosen tier, or "" (with Found==false) when no
// permitted tier answered. The Steps slice is an ordered trace suitable for an admin view.
//
// Security:
//   - Only ResolveFailsafeDiscoveryChain-permitted tiers are walked (CWE-285/862, NIST AC-3): a
//     centralized tier the policy forbids can never be selected.
//   - The walk is bounded by a per-tier timeout and an overall deadline (CWE-400/770), probes run
//     sequentially (no goroutine fan-out), and a probe panic is contained (CWE-248).
//   - Fail-closed: when nothing answers, the caller gets no tier, not a silent central fallback.
func EscalateDiscovery(ctx context.Context, pol MutualDiscoveryPolicy, probes map[DiscoveryTier]TierProbe, opts EscalationOptions) EscalationResult {
	perTier, overall, now := opts.clampDurations()

	// SECURITY (CWE-285/862): compute which tiers the policy permits AND for which we actually hold a
	// probe. A tier without a probe is marked unavailable here so ResolveFailsafeDiscoveryChain, and
	// therefore the whole walk, never even considers claiming it reachable (fail-closed). Passing the
	// policy through the existing filter guarantees escalation obeys the mutual opt-in rules.
	haveProbe := map[DiscoveryTier]bool{
		TierDecentralizedDHT:      probes[TierDecentralizedDHT] != nil,
		TierLanMdns:               probes[TierLanMdns] != nil,
		TierPublicStun:            probes[TierPublicStun] != nil,
		TierMeshDiscoveredCentral: probes[TierMeshDiscoveredCentral] != nil,
		TierStaticCentralFallback: probes[TierStaticCentralFallback] != nil,
	}
	permitted := ResolveFailsafeDiscoveryChain(pol, haveProbe)

	result := EscalationResult{Steps: make([]EscalationStep, 0, len(permitted))}

	// Establish the overall deadline relative to the injectable clock, and honour the caller's ctx.
	start := now()
	deadlineCtx, cancel := context.WithTimeout(ctx, overall)
	defer cancel()

	for _, tier := range permitted {
		// SECURITY: stop before probing once the overall budget is spent (CWE-400). We record the
		// remaining tiers as skipped so the trace is honest about what was and was not checked.
		if now().Sub(start) >= overall || deadlineCtx.Err() != nil {
			result.DeadlineHit = true
			result.Steps = append(result.Steps, EscalationStep{Tier: tier, Probed: false, Reason: "deadline reached before probe"})
			continue
		}
		probe := probes[tier]
		if probe == nil {
			// Defensive: haveProbe already excluded these, but never trust a tier we cannot probe.
			result.Steps = append(result.Steps, EscalationStep{Tier: tier, Probed: false, Reason: "no probe registered"})
			continue
		}
		pr := runTierProbe(deadlineCtx, probe, perTier)
		step := EscalationStep{Tier: tier, Probed: true, Available: pr.Available, LatencyMs: pr.LatencyMs, Reason: pr.Reason}
		result.Steps = append(result.Steps, step)
		if pr.Available {
			// First permitted, reachable tier wins (decentralized-first). Stop — do not probe lower
			// (more centralized) tiers once a higher one answers.
			result.Selected = tier
			result.Found = true
			return result
		}
	}

	// SECURITY (fail-closed, NIST SI-13): reaching here means no permitted tier answered. Selected
	// stays "" and Found stays false; the caller must not substitute any other tier.
	if !result.DeadlineHit {
		result.Exhausted = true
	}
	return result
}

// StaticProbe builds a TierProbe that always reports the given availability. It is a convenience for
// wiring a tier whose liveness is already known (e.g. a configured static fallback) and for tests.
// It honours ctx cancellation so it composes correctly under the engine's timeouts.
func StaticProbe(available bool, latency time.Duration, reason string) TierProbe {
	ms := latency.Milliseconds()
	if ms < 0 {
		ms = 0
	}
	return func(ctx context.Context) ProbeResult {
		// Respect an already-cancelled context so a static probe cannot mask a spent deadline.
		if err := ctx.Err(); err != nil {
			return ProbeResult{Available: false, Reason: "context cancelled"}
		}
		return ProbeResult{Available: available, LatencyMs: ms, Reason: reason}
	}
}
