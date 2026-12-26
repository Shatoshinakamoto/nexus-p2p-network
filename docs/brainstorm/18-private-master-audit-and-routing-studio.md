# 18 · The private master's code: audit, fixes, the routing studio and the ladder result

<!--
  Purpose: Pass 7 of the brainstorm. For the first time the brainstorm reads the private master repository's actual code (master
  registry, master web app, deploy). The maintainer uploaded it as a zip, and it now sits in its own folder as a local mirror. This page
  records what the code is, the security findings and their fixes (P7-S1 to P7-S3, P7-F2), the routing studio
  built from page 08, and a calculation (calculations.md section 17) that changes page 08's default strategy.
  Part of the Brainstormed.md notebook.
  Trust boundaries touched: the registry's client-address handling (rate limits, per-source caps, rendezvous
  candidate filter), the Stuns probe (outbound UDP to a registrant-named host), the master web app (admin plane).
  Status: findings P7-S1 to P7-S3 and P7-F2 are FIXED and tested (in both repositories where the code is shared).
  The routing studio is BUILT as a local dry run (no server side). Everything else on this page is proposed.
-->

**Status:** Pass 7, 2026-12-03. Fixes are built and tested. The routing studio is built and makes no network calls. The other items are proposals.

## 1. What the private repository contains (measured)

**Update 2026-12-05:** the mirror of the private repository from PR 658 was **not merged** into public P2P-AI (maintainer's decision 2026-12-05); its changes stay on branch `arena/ba6119b1-p2p-ai` until ported to the real private master repository. The text below describes the branch.

The private code was read from a mirror at the folder with the mirror of the private repository on that branch. It was imported from
the uploaded zip of the private master repository (commit `bcbec64`, 136 entries). The Arena GitHub app gets HTTP 403 on the real
repository, so this local mirror is how agent sessions work on it. The mirror page has the sync-back steps and
the **remove before going public** gate (RS-5).

| Part | What | Size | Tests |
|---|---|---:|---|
| `master/registry` | Node.js master registry (ADR-032 phase 3): signed adverts (the public directory's code), master-signed Stuns and gateway lists (1 h lists, online cert ≤ 120 days), Stuns sign-up with a live probe, opt-in reach rendezvous | 8 source files, 1,120 lines | `node --test`, **34/34** (was 20 at import) |
| `master/web` | Vite + React app, a copy of the public `decentralized/web` with the master's admin plane: accounts, keys, audit, hub clusters, placement, network map | 12 pages, 1,612 lines of source with the studio | vitest, **70/70** (was 45) |
| `master/protocol` | Not stored: synced from public `decentralized/protocol` at `master/PROTOCOL_PIN` by `scripts/sync_protocol.sh` | — | — |
| `master/local` | `master_local.py`: the whole master on one machine | — | archived runs from 2026-11-21 |
| `deploy/` | Compose with a Cloudflare Tunnel, no inbound TCP, hardened services, keys as 0600 files | — | — |

`npm audit`: 0 vulnerabilities in `master/registry`, `master/web` and the public `decentralized/directory`.

**What the code confirms about page 06 (the repo split).**
* The private repo already depends on the public one through a pinned copy of the protocol. That is the pattern
  ADR-043 proposes for the gateway module, already working at small scale.
* Its weak point is **drift**, finding P7-F2 below. A pin that nobody bumps silently disagrees with the network.
* The root hub is the public Go gateway (`GATEWAY_MASTER=off`), so the private repo holds **no Go code** today.
  [Page 17](17-restructure-registry-snapshot-and-packages.md) R-3 (package seams) is therefore what makes a private
  Go hub possible, not a refactor of existing private code.

## 2. Findings and fixes

| Id | Where | Problem | Fix | Tests |
|---|---|---|---|---|
| **P7-S1** | Registry `server.ts`, public directory `server.ts` (shared code) | With trust-proxy on, the **leftmost** `X-Forwarded-For` entry from **any** peer was believed. Cloudflare appends to a header the client already sent, so a client chose its own address. That allowed bypassing the rate limit, flushing the limiter for everyone, dodging the per-source cap, and naming a victim as its rendezvous candidate (CWE-348, CWE-290, CWE-406) | New `client_ip.ts`, a port of the Go gateway's `client_ip.go`. It believes forwarded addresses only from `DIRECTORY_TRUSTED_PROXIES` (≤ 32, no `/0`), reads right to left, and falls back to the peer on bad headers. Trust-proxy without a list stops start-up. Compose pins the tunnel and quick-registry addresses | `client_ip.test.ts` (8) in both repos |
| **P7-S2** | Registry `stuns.ts` | The probe-pacing map (one probe per target per minute) was **cleared** at 4,096 targets. A signed key re-registering with a new port each time could wipe it and have the master probe a victim again at once (reflection, CWE-406, CWE-770) | Entries older than the 60 s gap are dropped first. If 4,096 targets really were probed inside one minute, new probes are refused (`probe_busy`, fail closed) | `master.test.ts`: fails on the old code |
| **P7-S3** | Rendezvous `allowConnect` (both repos); every per-source count | The connect budget map was **cleared** at 10,000 sources. Each IPv6 address counted as its own source, and one client usually has a /64 = 2^64 addresses (CWE-770) | Idle sources are dropped first, then the least recently used one. The map is never cleared. `rateKey()` counts an IPv6 /64 as one source for the limiter, the per-source caps and Stuns sign-up. The rendezvous still checks the full address | `rendezvous.test.ts` and `client_ip.test.ts`: the budget test fails on the old code (checked by reverting it) |
| **P7-F2** | `master/PROTOCOL_PIN` | Pinned at `29eced7` (2026-11-21). The 2026-12-01 advert fields (`offers.sandbox`, `tls_pin_sha256`, dev-orchestrator `role`, `open_slots`) were refused as `bad_shape`, so tool-offering gateways and dev-orchestrators were **invisible on the master's lists** | Pin bumped to `0a0ef43`. New `protocol_pin.test.ts` publishes current adverts and fails if the pin falls behind again | Fails with the old pin (`bad_shape`), passes with the new one |

**One pattern, three times.** P7-S1's limiter, P7-S2 and P7-S3 all used the same idiom:
`if (map.size > N) map.clear()`. It bounds memory (CWE-770), but it gives an attacker a **reset button**: fill
the map with fresh keys and everyone's budget starts over. The rule for this codebase is now:

> A bounded map of security state may **evict** (oldest first, or entries that no longer matter) or **refuse**
> (fail closed); it must never **clear**.

The Go gateway should be audited for the same idiom. The `grep` is cheap, and it is listed as a next step in
§6.

**Known gaps that remain** (from the private docs, unchanged):
* No revocation list for the online certificate. Its maximum life is 120 days, and the lists are signed for 1 h.
* Quick-tunnel and live tests are pending.
* The web admin plane uses the same bearer key path as the public app, plus an admin TOTP session header.

## 3. The routing studio (built)

[Page 08](08-private-frontend-and-routing-studio.md) section 4 is now code in the private web app:
`master/web/src/routing.ts` (math and schema) and `src/pages/RoutingStudio.tsx` (a "Routing" tab).

* **What it does.** It picks engine lanes per role (planner, worker, verifier, summariser) over every Ollama /
  NEXUS / tools-node combination, one of the eight strategies, and ladder settings over the four rungs (edge, mid,
  apex, distributed). It shows expected cost, latency and P(solved) for **every** strategy side by side, the best
  start rung for a given per-attempt overhead, and the till-solved rounds. It also loads and saves the profile
  JSON of 08 §4.5.
* **Security.**
  * No network calls: it is a dry run until ADR-045 adds a gateway endpoint.
  * Pasted profiles are capped at 16 KiB and parsed with a strict schema: fixed key sets, enumerated values,
    bounded numbers. `__proto__` and unknown keys are refused (CWE-20, CWE-1321).
  * Validation errors are fixed messages and never echo the pasted input.
* **Numbers.** It uses the same formulas as `capacity_model.py` section 6, and the tests pin the values in
  calculations.md (climb 10.24, tiered 66.63, apex 64, `roundsFor(0.3, 0.95)` = 9).

## 4. The ladder result: the yo-yo is not a good default

Page 08 proposed `ladder_updown` (the "yo-yo") as the default. The idea was that after `s` straight successes the
next task starts one rung lower, and after a failure it starts one rung higher, like TCP's AIMD. Building the
studio forced exact numbers, and they disagree with that.

**Model** (calculations.md section 17, exact stationary values, no simulation).
* The task stream is half easy and half hard. Acceptance per rung, edge to distributed, is 0.90 / 0.95 / 0.97 /
  0.99 for easy tasks and 0.05 / 0.15 / 0.50 / 0.90 for hard ones. Costs are 1 / 4 / 16 / 64.
* **rho** is the chance that the next task has the same difficulty as the last one (runs of similar work).
* **V** is a fixed overhead every attempt pays: re-reading a long prompt (section 16) or running the tests.

**The state.** The yo-yo is a Markov chain on (difficulty, start rung, success streak). Its long-run cost per task
is `Σ π(d, r, k) · climb_cost(p_d, from r, V)`, where π is the chain's stationary distribution. π is found
exactly by power iteration on the lazy chain.

| V | climb from edge | best single start | best start per task class | yo-yo down=1 (rho 0 / 0.9 / 0.99) | yo-yo down=3 (rho 0 / 0.9 / 0.99) |
|---:|---:|---:|---:|---:|---:|
| 0 | 22.5 | 22.5 | 22.5 | 28.1 / 26.8 / 26.5 | 43.1 / 33.1 / 30.9 |
| 8 | 39.6 | 38.2 | 35.2 | 41.8 / 38.2 / 37.5 | 53.2 / 42.7 / 40.1 |
| 32 | 90.8 | 73.4 | 66.4 | 82.9 / 72.4 / 70.6 | 83.3 / 71.4 / 67.8 |

**Why the yo-yo loses.**
1. **Hysteresis traps it high.** With `down = 3`, one failure on the edge needs three straight first-try
   successes to come back. Even a 99 % edge model starts only about 68 % of tasks on the edge, as the studio's
   test shows. Every task started one rung too high pays that rung's cost.
2. **It reacts to the wrong signal.** A failure on a *hard* task moves the start up for the *easy* tasks that
   follow. Unless tasks come in long runs (rho → 1), the chain mostly measures the mix, not the task.
3. **Climbing already adapts per task.** Climbing from the cheapest useful rung pays the failed cheap attempts
   only on the tasks that need more. With V = 0 those attempts cost almost nothing (1 + 4 units), so climbing
   from the edge is optimal (22.5).

**When the yo-yo helps.** Only when each attempt carries a large overhead **and** tasks come in runs. At V = 32
and rho = 0.99 it beats climbing from the edge (67.8 vs 90.8) and even the best single start (73.4). In effect it
is a crude classifier that uses the last task's outcome.

**What wins.** Choose the start rung **per task class** with `bestStart(posteriorP(class), V)`: 22.5 / 35.2 / 66.4.
How good must the class signal be? calculations.md section 17 has the full table:

| V | accuracy 100 % | 90 % | 80 % | 70 % | 50 % (no information) | best yo-yo, rho 0.99 |
|---:|---:|---:|---:|---:|---:|---:|
| 8 | 35.2 | 36.4 | 37.5 | 38.0 | 38.2 | 37.5 |
| 32 | 66.4 | 69.0 | 70.7 | 72.4 | 73.4 | 67.8 |

* At V ≤ 8, a classifier that is right 80 % of the time already ties the best yo-yo.
* At V = 32 with long runs, the classifier must be right about 95 % of the time (68.0) to match it.
* **The last task's class is such a classifier.** After a task is solved, the rung that solved it and the
  verifier say how hard it was. Using that label for the next task gives accuracy `rho + (1 − rho)/2`: 0.95 at
  rho 0.9 and 0.995 at rho 0.99. That costs 68.0 and 66.6 at V = 32, both below the best yo-yo setting (71.4 and
  67.8). `scripts/test_capacity_model.py` checks that this holds for rho in {0.9, 0.99} and V in {8, 32}.

**Decision for page 08** (proposed in ADR-052).
* The default strategy is **`climb` from `bestStart`**. The start rung is chosen per task class from the Beta
  posteriors (`posteriorP`) and the measured per-attempt overhead.
* In sessions, the previous task's solved rung is a class feature.
* `ladder_updown` stays available as an option for long runs of one task kind with expensive attempts. It is no
  longer the default.
* The studio shows the best start next to the strategy table, so an operator sees this trade-off before saving a
  profile.

**Caveat.** The p values are illustrative. The conclusion depends on their *shape* (easy tasks are easy
everywhere; hard tasks need the top rungs) and on V. The real p come from the experience store's `route` records
(page 08 §4.4). Experiment queue row 21 measures V and the class accuracy.

## 5. The admin plane and RS-2 (plan from the code)

Read from `master/web/src/api.ts` and the pages. The admin plane already calls `/v1/admin/{keys, usage, audit,
accounts, hub, hub/what-if, hub/clusters, hub/projects/*/cluster, hub/members/cluster}` on the root hub, with a
`X-P2P-Admin-Session` TOTP header. That gives page 06's RS-2 ("admin scopes on opted-in gateways") a concrete
shape:

| Step | Change | Boundary |
|---|---|---|
| RS-2a | Group the existing admin routes into the scopes `observe` (GET usage, audit, hub, what-if), `propose` (the what-if and routing-profile dry runs) and `apply` (key, account and cluster changes) | Gateway `api_admin`; NIST AC-6 |
| RS-2b | An opted-in gateway grants the master a signed scope grant: master key, scopes, expiry ≤ 30 days, revocable at the gateway. It reuses the advert signature domain style with a new prefix | Gateway config; CWE-345 |
| RS-2c | The web app's Admin tab lists gateways by grant and greys out actions outside the scope. The server enforces the scope; the UI only mirrors it | Web; never trust the client (CWE-602) |
| RS-2d | Routing profiles (ADR-045): `POST /v1/admin/routing/profiles` with the studio's exact schema, server-side validation, and `propose` scope for dry runs and `apply` scope to activate | Gateway; CWE-20 |

## 6. Next steps

1. **Go audit for map-clear resets.** `grep -n "clear(\|= make(map" ` over the limiters and caches in
   `P2P-AI-Gateways/Go/internal/gateway`, then apply the evict-or-refuse rule. Go is not available in this sandbox,
   so this needs a PC run.
2. **Protocol pin check in CI** for the private repo. The new test fails when the pin falls behind; also
   compare `PROTOCOL_PIN` with public `main` weekly.
3. **Experiment queue row 21.** Measure V (prompt re-read plus tests) per task kind and the accuracy of the
   "previous task's class" signal, from `route` records.
4. **Sync the mirror back** to the real private master repository when a session or machine can push to it
   (LOCAL-MIRROR.md).
5. **RS-5 gate.** Remove the folder with the mirror of the private repository and the zip, and rewrite history, before P2P-AI goes public.
