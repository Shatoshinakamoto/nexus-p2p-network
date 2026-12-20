# 5-tier failsafe discovery: real probe + escalation engine

Added 2026-12-20. Code: `P2P-AI-Gateways/Go/internal/gateway/decentralized_discovery_escalation.go`
(engine + tests). Builds on the tier definitions and the mutual-opt-in policy filter in
[`decentralized_discovery_failsafe.go`](../../P2P-AI-Gateways/Go/internal/gateway/decentralized_discovery_failsafe.go).
Related: [lan-discovery.md](lan-discovery.md), [node-discovery.md](node-discovery.md),
[nat-traversal-design.md](nat-traversal-design.md).

## 1. Overview

The gateway advertises a **5-tier, decentralized-first failsafe discovery chain**
(`decentralized_dht_gossip` → `lan_mdns_broadcast` → `public_stun_rendezvous` →
`mesh_discovered_central_directory` → `static_central_fallback`). Until now the mesh-discovery API
declared **every tier available** with a hard-coded `map[DiscoveryTier]bool{...: true}` and nothing
ever probed a tier or escalated when one was down — so the "failsafe" reported healthy tiers it had
never checked. (Audit finding: *5-Tier-Failsafe-Escalation* was a STUB.)

This feature adds the missing mechanism: given per-tier liveness **probes**, `EscalateDiscovery`
walks the tiers the mutual-opt-in policy permits, in order, and selects the **first tier that
actually answers** — bounded in time and fail-closed. It does not add the transports themselves
(real DHT/mDNS/STUN clients are separate, larger work, P01); it is the probe-and-escalation engine
those transports plug into, replacing the hard-coded availability map.

## 2. How it works

```mermaid
flowchart TD
  A[EscalateDiscovery pol, probes, opts] --> B[haveProbe = tiers with a registered probe]
  B --> C[permitted = ResolveFailsafeDiscoveryChain pol, haveProbe]
  C --> D{next permitted tier?}
  D -- none --> X[Exhausted: select nothing fail-closed]
  D -- yes --> E{overall deadline spent?}
  E -- yes --> Y[DeadlineHit: record remaining as skipped]
  E -- no --> F[run probe under per-tier timeout, recover panic]
  F -- available --> G[Select this tier, stop decentralized-first]
  F -- unavailable --> D
```

Key points:

- **Policy first, probe second.** The permitted set comes from `ResolveFailsafeDiscoveryChain`, so a
  tier the mutual opt-in forbids is never probed or selected, whatever its probe would say.
- **A tier with no probe is unavailable**, never assumed up — the exact opposite of the old
  hard-coded `true`.
- **Decentralized-first, stop on first success:** once a higher (more decentralized) tier answers,
  lower (more centralized) tiers are not probed.
- **Bounded:** each probe runs under `PerTierTimeout`; the whole walk under `OverallDeadline`; probes
  run sequentially (no goroutine fan-out); at most the five fixed tiers are probed.
- **Fail-closed:** a probe that errors, times out, or panics counts as unavailable; when nothing
  answers the result selects no tier (the caller must not substitute one).

## 3. How it is secure

Threat model: a probe reaches an **untrusted** network tier, so it may hang, error, panic, or try to
push the gateway onto a tier the operator never permitted; a hostile tier may also return an
oversized status string.

| Control | Threat | Standard |
|---|---|---|
| Only `ResolveFailsafeDiscoveryChain`-permitted tiers are walked | escalation onto a policy-forbidden (e.g. centralized) tier | CWE-285, CWE-862; NIST AC-3 |
| No probe / error / timeout / panic ⇒ tier unavailable; empty selection when none answer | silent fallback, assuming an unchecked tier is up | NIST SI-13 (fail-safe) |
| Per-tier timeout + overall deadline, sequential probes, ≤5 probes | a hung or slow tier stalling discovery; goroutine blow-up | CWE-400, CWE-770, CWE-835 |
| Probe panic recovered, generic reason recorded (never the panic value) | crash via a probe; internal detail in a trace | CWE-248, CWE-209 |
| `Reason` clamped to 200 bytes; engine adds no addresses/secrets | oversized or sensitive data in an operator trace | CWE-200, CWE-532 |
| Durations clamped (zero/negative/huge all normalised) | misconfiguration into an unbounded or zero wait | CWE-400, CWE-20 |

The engine performs **no trust decision** about a discovered peer: a selected tier is only *where to
look*; authenticating a peer is still the signed-advert + certificate-pin step in the discovery
path (CWE-345).

## 4. How to use it

```go
probes := map[gateway.DiscoveryTier]gateway.TierProbe{
    gateway.TierDecentralizedDHT: func(ctx context.Context) gateway.ProbeResult {
        // real DHT bootstrap ping here; honour ctx; return {Available, LatencyMs, Reason}
    },
    gateway.TierLanMdns:               lanMdnsProbe,
    gateway.TierPublicStun:            stunProbe,
    gateway.TierStaticCentralFallback: gateway.StaticProbe(true, 0, "configured"),
}
res := gateway.EscalateDiscovery(ctx, policy, probes, gateway.EscalationOptions{
    PerTierTimeout:  2 * time.Second,
    OverallDeadline: 10 * time.Second,
})
if res.Found {
    // res.Selected is the live, policy-permitted, decentralized-first tier; res.Steps is the trace.
} else {
    // fail-closed: no permitted tier answered — do NOT fall back on your own.
}
```

`StaticProbe(available, latency, reason)` builds a probe for a tier whose liveness is already known
(e.g. a configured static fallback) and for tests.

## 5. Dependencies

Go standard library only (`context`, `time`) — no new third-party dependency. CVE status: no new
dependency introduced, so no new CVE surface; the existing module's dependencies are unchanged by
this file (verify with `govulncheck ./...`, 2026-12-20).

## 6. Limitations & known risks

- **Transports not included.** The concrete probes (DHT ping, mDNS query, STUN binding) are the
  real transports (P01), still to be built; until a tier has a real probe it is treated as
  unavailable (safe). This file is the mechanism, not the transports.
- **Not yet wired into the API.** The mesh-discovery handler
  (`fullstack_uacl_and_mesh_api.go`) still builds its availability map by hand; swapping that call
  site to `EscalateDiscovery` with real probes is a one-line follow-up, kept separate here to avoid
  touching that shared file in this change.
- Probe latency is self-reported; it is advisory (for the trace), not used for selection beyond
  available/unavailable.

## 7. Troubleshooting

- **`Found==false, Exhausted==true`:** every permitted tier was probed and none answered — check the
  per-tier probes and the mutual-opt-in policy (a missing opt-in leg excludes the central tiers).
- **`DeadlineHit==true`:** the overall deadline stopped the walk; later tiers show `Probed=false`.
  Raise `OverallDeadline` or lower `PerTierTimeout`.
- **A tier you expected is never probed:** either the policy forbids it, or no probe is registered
  for it.

## 8. Test evidence

`cargo`-equivalent Go tests in
`P2P-AI-Gateways/Go/internal/gateway/decentralized_discovery_escalation_test.go` (first-tier-wins,
escalate-past-unavailable, policy-forbidden-tier-never-selected, mesh-central-needs-full-opt-in,
no-probe-fail-closed, panic-contained, probe-timeout, overall-deadline, exhausted, option-clamping,
reason-clamp). HistoryTest run: see the linked run in [CHANGELOG.md](../CHANGELOG.md).
