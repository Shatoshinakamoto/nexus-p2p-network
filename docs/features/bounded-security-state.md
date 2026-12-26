# Bounded security state: evict or refuse, never clear (ADR-053)

## 1. Overview
The gateway keeps per-client security state in memory: request rate buckets, authentication-failure counts and
lockouts, the rendezvous connect budget, the licence-attestation retry pacing, and the account service's sign-in and
sign-up windows. Each map has a size bound so memory cannot grow without limit (CWE-770). Until 2026-12-07 the Go
code met the bound by **clearing the whole map** once it was full. A client that sprayed fresh addresses could
therefore wipe every other client's limits and lockouts at once, including the lockout of an address that was
guessing keys. ADR-053 (Pass 7) fixed the same idiom in the TypeScript directory and the private master registry on
2026-12-03; this page covers the Go side (ADR-053 step 4).

## 2. How it works
- `P2P-AI-Gateways/Go/internal/gateway/bounded_state.go`:
  - `evictOldest(m, lastUse)` removes the least recently used eighth of a full map (at least one entry).
  - `rateKey(ip)` gives the key that per-source accounting uses: an IPv4 address itself (a mapped IPv4 address
    counts as IPv4), an IPv6 address's /64 prefix (`2001:db8:1:2::/64`), anything else unchanged. Zones are dropped.
- When a map is full and a **new** key arrives, entries that no longer matter go first (ended windows, expired
  lockouts, idle rate buckets, stale pacing); only if it is still full does `evictOldest` run.

| Map | File | Bound | Key | Order of eviction |
|---|---|---|---|---|
| IP and key rate buckets (`ipLimit`, `keyLimit`, attached-peer buckets) | `core.go` `RateLimiter` | 50,000 (peers: 2x attached peers) | `rateKey(ip)` for the IP limiter; key id / peer id otherwise | full (idle) buckets, then least recently used |
| Auth failures and lockouts | `core.go` `AuthFailTracker` | 50,000 each | `rateKey(ip)` inside the tracker | ended failure windows / expired lockouts, then oldest failure / soonest-ending lockout |
| Rendezvous connect budget | `reach_rendezvous.go` (gateway), `P2P-AI-Nodes/Go/internal/reach/rendezvous.go` (p2preach) | 10,000 sources | IPv4 address or IPv6 /64 | sources idle for a minute, then least recently asked (a refused source still counts as active) |
| Licence attestation retry pacing | `licence_attest.go` | `licenceAttestMax` | model name | entries past the retry pause, then oldest |
| Account service sign-in / sign-up windows | `internal/accounts/server.go` `limiter` | 50,000 | `rateKey(ip)` | ended windows, then the windows that started first |

```mermaid
flowchart LR
  R[request from ip] --> K[rateKey: IPv4 or IPv6 /64]
  K --> Q{key known or map below bound?}
  Q -- yes --> U[update the key's state]
  Q -- no --> S[drop entries that no longer matter]
  S --> F{still full?}
  F -- no --> U
  F -- yes --> E[evict least recently used 1/8] --> U
```

Caches that hold no per-client security state (model-info cache, licence attestation results, the node's model-size
cache) still reset when full: a reset there only costs a re-read and cannot lift anyone's limit.

## 3. How it is secure
- **Threat:** an attacker with many addresses (an IPv6 /64 has 2^64) fills a bounded map with fresh keys to reset
  rate limits (NIST SC-5) or brute-force lockouts (CWE-307, NIST AC-7), or to get one budget per address.
- **Controls:** never clear (ADR-053 rule 1); one budget per IPv6 /64 (rule 2); tests fill each map and check that
  an earlier client's state survives (rule 3). Memory stays bounded (CWE-770). Eviction runs only when a map is full
  and frees an eighth at once, so its sort costs at most O(n log n) per n/8 new keys (no CPU amplification, CWE-400).
- Exact-address decisions (own-address checks, allow-lists, logs) keep the full address; only counting uses `rateKey`.
- Shared Redis limits (`GATEWAY_REDIS_URL`) receive the same `rateKey` value, so replicas agree.

## 4. How to use it
Nothing to configure: the behaviour is always on. Existing settings (`GATEWAY_IP_RATE_RPS`, `GATEWAY_IP_RATE_BURST`,
`GATEWAY_AUTH_FAIL_LIMIT`, rendezvous `ConnectPerMin`) keep their meaning; on IPv6 they now apply per /64.

## 5. Dependencies
Go standard library only (`net/netip`, `sort`, `slices`). No new third-party module.

## 6. Limitations and known risks
- Clients that share one IPv6 /64 (rare outside one household, host or VPS) share one budget and one lockout.
- Under a genuine flood, the least recently used clients can lose their state; an active client does not.
- A carrier that gives many customers addresses inside one /64 would see them throttled together; raise the
  per-address rates if that happens.

## 7. Troubleshooting
- "429 rate_limit_exceeded" for several machines behind one IPv6 router: they are one source now; raise
  `GATEWAY_IP_RATE_RPS` / `_BURST`, or give them API keys (key limits are separate).
- API clients and nodes have separate `AuthFailTracker`s since 2026-12-26 (same limit, 50,000 entries each), so one kind cannot
  lock out the other behind a shared address.
- Lockout of a whole /64 after failed sign-ins from one machine: the lockout lasts its normal time (`AuthFailTracker`
  lockout, 60 s by default) and clears on its own.

## 8. Test evidence
- Go gateway module, all 8 packages: [2026-12-07_191536Z_gateway_739524a](../../HistoryTest/runs/2026-12-07_191536Z_gateway_739524a/RUN.md)
  (new tests `bounded_state_test.go`, `internal/accounts/limiter_bound_test.go`).
- p2preach rendezvous: [2026-12-07_191927Z_node-go_739524a](../../HistoryTest/runs/2026-12-07_191927Z_node-go_739524a/RUN.md)
  (`TestRendezvousConnectBudgetSurvivesFloodADR053`).
