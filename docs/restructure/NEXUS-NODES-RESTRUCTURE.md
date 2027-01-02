# Restructuring the network for NEXUS nodes (plan and status)

<!--
  Purpose: one page that maps every part of the owner's 2026-12-05 request ("restructure P2P-AI for NEXUS
  nodes") to what already exists, what this restructure built, and what comes next, in build order.
  It links the detailed designs (docs/brainstorm/04, 05, 06, 07, 08, 13) instead of repeating them.
  Trust boundaries: none (documentation). No secrets, hostnames or private data.
  Status: living plan. Started 2026-12-05. Update the status column with evidence (commit or HistoryTest run).
-->

**Request (owner, 2026-12-05), in short.** Volunteers can offer NEXUS models next to Ollama ("bruteforce") models,
and the network must tell them apart. Heavy work goes to NEXUS, light work to Ollama, also on one volunteer that
runs both. Gateways build clusters by themselves from counts of each kind ("N Ollama, M NEXUS" or "N total") and
open new clusters as volunteers join. Every routing mode is available: NEXUS with or without dynamic slices, NEXUS
proxy, Ollama, mixes, until-solved, the tier ladder up and down, and custom routes. Tool/sandbox-only nodes work
together with model-only nodes, with synchronisation in clusters, dev orchestration, gateways and federations. A
light desktop node uses the ported Codex sandbox (Windows and Linux), sandboxed Playwright and one-click Ollama.
The master gateway and its frontend move to the private master repository, so P2P-AI becomes the public release repository.

**Ground rules kept.** Everything new is opt-in and off by default (today's behaviour is unchanged unless an
operator turns it on). Lane and engine data from nodes are claims: they only reorder or narrow nodes that already
passed trust, approval, requirement, licence and capacity filters (NIST AC-4, AC-6). Native NEXUS is never treated
as equal to the Ollama original without the gateway's own parity list (ADR-038 E3).

## 1. Status of every ask

| # | Ask | State | Where |
|---|---|---|---|
| 1 | Advertise NEXUS models distinctly from Ollama models | **Built 2026-12-05 (NR-1)**: nodes send an `engines` list (`ollama`, `nexus-proxy`, `nexus-native`, `nexus-swarm`); the gateway keeps it per node and shows `engine_lanes` and `engine_pool` in the admin status. The Go node sends `ollama` and, with the proxy, `nexus-proxy`. | `P2P-AI-Gateways/Go/internal/gateway/engine_lanes.go`, `P2P-AI-Nodes/Go/internal/node/engine_lanes.go`, [feature page](../features/engine-routing-and-auto-clusters.md) |
| 2 | Heavy work to NEXUS, light work to Ollama, also on one dual-engine volunteer | **Built 2026-12-05 (NR-2)** for chat requests, behind `GATEWAY_ENGINE_ROUTING=auto`: heaviness score, reorder inside each tier, hysteresis band. Dual-engine memory ledger and slot split (NX-3) **built 2026-12-07 (NR-7)**. | `engine_routing.go`; design [brainstorm/04](../brainstorm/04-nexus-integration-and-engine-routing.md) NX-2/NX-3 |
| 3 | Gateway auto-clustering by counts of each kind, new clusters as volunteers join | **Built 2026-12-05 (NR-4)**: `GATEWAY_AUTO_CLUSTERS=engine|total`, shard sizes per pool, trust class in the key, shard cap, merge with hysteresis, even-out rebalance, admin status `shards`. Routing by shard is **built (NR-6, 2026-12-05)**: run stickiness, tools-node pairing, shards in federation adverts. | `autocluster.go`; design [brainstorm/05](../brainstorm/05-auto-clustering.md) |
| 4 | Routing modes: NEXUS (with/without slices), proxy, Ollama, mixes | **Built 2026-12-05 (NR-2)**: header `X-P2P-Engine-Policy: auto | ollama | nexus | nexus-proxy | nexus-native | nexus-slice | mixed`. Native and slice lanes route only once nodes advertise them (Go node: after ADR-038 E4, **NR-8**). | `engine_routing.go` |
| 5 | Tier ladder up and down, custom routes | **Built 2026-12-05 (NR-3)**: header `X-P2P-Route: climb-up | climb-down | custom:STEP,...` (STEP = tier, tier/engine or */engine). | `route_ladder.go` |
| 6 | Until-solved, repetitive ladder up/down | **Built 2026-12-05 (NR-5)** for agent runs (they have tests that say "solved"): `X-P2P-Route: until-solved[:tiers]` climbs a rung after 2 failing test results in a row; `ladder-bounce[:tiers]` also climbs down after a pass. **P11-4 (2026-12-06):** opt-in `until-solved-index[:tiers]` picks the rung by expected cost per success instead (`ladder_index.go`). Engine policy applies to every model call of the run. Not offered on plain chat (no check says "solved"). | `run_route.go`, section 3 |
| 7 | Tool/sandbox-only nodes synchronised with model-only nodes | Roles `models`/`tools`/`both`, tool host selection and signed workspace sync are **built** (ADR-037). Tool-only nodes now get their own auto-cluster pool (`tools`). Tools node as run orchestrator with a scoped grant (TN-1) is **built** (NR-10, 2026-12-05/06, opt-in). | [brainstorm/07](../brainstorm/07-tool-only-nodes-and-sync.md) |
| 8 | Sync in clusters, dev orchestration, gateways, federations | Workspace sync (L2) **built**. The pure, tested `internal/syncfabric` package (HLC, CRDT boards, Merkle digests, signed envelopes) is **built 2026-12-05**; wiring: **L1 inventory digests gateway <-> federation hub built 2026-12-05** (`GATEWAY_FABRIC_INVENTORY_SYNC=on`); shared boards between Dev-Orchestrators next. | [brainstorm/07](../brainstorm/07-tool-only-nodes-and-sync.md) TN-2/TN-3 |
| 9 | Light desktop node: Codex sandbox (Windows + Linux), sandboxed Playwright, one-click Ollama, bundled installers | One-click Ollama install **built** (2026-12-04, pinned installers). Codex Windows sandbox C1/C3/C5 **built**, C2/C4 open. Barebone runner contract for every OS is **designed** (page 13). Playwright runs in the `dev-web` image today. **Next (NR-12)**. | [brainstorm/13](../brainstorm/13-barebone-sandboxed-node.md), [desktop-ollama-install](../features/desktop-ollama-install.md), [codex-windows-sandbox](../features/codex-windows-sandbox.md) |
| 10 | Move the master gateway and its frontend to the private master repository; P2P-AI becomes the public release | The private master repository **exists** with the master registry, root-hub deploy and a routing-studio page. The split rule ("consume, do not fork"; member-side code stays public) and the phases are **designed**. **Next (NR-13)**, plus the history/secret review before going public (page 06 section 5). | [brainstorm/06](../brainstorm/06-repo-split-private-master.md) |
| 11 | Private web frontend with advanced routing control | Done (closed 2026-12-12; remaining work: PRC-G-19, Private PRV-12c; the studio controls and chat frontend are built in the private master repository, NR-13 and G-15); was: **Designed** (routing studio). The studio now has real controls to drive: the two headers above and the auto-cluster settings. **Next (NR-13)**. | [brainstorm/08](../brainstorm/08-private-frontend-and-routing-studio.md) |
| 12 | Later: private fork of P2P-AI-IDE for autopilot / auto-improve | Deferred (2026-12-12; owner decision: PRC-G-30): **Designed** (page 06 section 6). Waits until the IDE is finished. | [brainstorm/06](../brainstorm/06-repo-split-private-master.md) |
| 13 | Multi-OS Docker dev environment with one project store | Done (closed 2026-12-12; remaining work: PRC-G-27 live run); was: **Designed** (NX-5, `scripts/p2p.py dev up`). Owned by the Develop-tab work. | [brainstorm/04](../brainstorm/04-nexus-integration-and-engine-routing.md) NX-5 |
| 14 | Limits on how many Dev-Orchestrators one user runs; public gateways carry a signed-in universal identity; gateways per IP; rate limiting as an on/off switch; the Private master as the final public service on the owner's Linux server via a Cloudflare Tunnel with a Worker failsafe (asked 2026-12-07) | **NR-16..NR-19 built 2026-12-07** (identity, per-person and per-address caps, switch; off by default; Worker failsafe in Private, real Cloudflare run open). | [brainstorm/21](../brainstorm/21-public-gateway-identity-limits-and-master-hosting.md), [operator-identity-and-limits.md](../features/operator-identity-and-limits.md) |

## 2. Build order (NR ids)

Each item lands on `main` as its own commit with tests, docs and a `HistoryTest/runs/...` archive. Items marked
"PC" also need a run on the owner's Windows PC (A: drive) before they are called done.

| Id | Item | State |
|---|---|---|
| NR-1 | Engine lanes in node capabilities and gateway (`engines`, pools, admin status) | **done 2026-12-05** |
| NR-2 | Engine routing for chat: heaviness classifier, `X-P2P-Engine-Policy` | **done 2026-12-05** |
| NR-3 | Routing modes for chat: `X-P2P-Route` climb-up, climb-down, custom | **done 2026-12-05** |
| NR-4 | Automatic clusters (labels, merges, rebalance, status) | **done 2026-12-05** |
| NR-5 | Agent runs: engine policy + route on runs; **until-solved** escalation; **ladder-bounce** down after a pass | **done 2026-12-05** |
| NR-6 | Shard-aware routing: **run stickiness done 2026-12-05** (a run's first model call fixes a home shard; later calls prefer it inside each tier); **tools-node pairing done 2026-12-05** (`tools_pairing.go`: a project's workspace copy prefers, among already-allowed idle peers, a node in its run's home shard, then the tools shard paired with it); **shards in federation adverts done 2026-12-05** (`federation_shards.go`: per-family counts only, `shards_v1` hello feature, strict hub parser, admin view). **hub-side routing on member shards done 2026-12-07** (`federation_hub_shard_route.go`: members with a free shard of the request's trust class first inside each tier, before project placement; ordering only) | done |
| NR-7 | Dual-engine memory ledger per device and slot split (NX-3) | **Built 2026-12-07** ([dual-engine-slot-split](../features/dual-engine-slot-split.md)): node optimiser + enforcement, gateway per-engine caps and demand shares; PC tuning run left |
| NR-8 | Native NEXUS lane in the Go node (ADR-038 E4) against the NEXUS runtime; `nexus/` model namespace; `/v1/models` `engine` field | **Built 2026-12-07** ([nexus-native-lane](../features/nexus-native-lane.md)): cloud live run on a real nexus-runtime; PC run with a real gateway left |
| NR-9 | `engines` in the Python, Rust, TypeScript and C++ nodes: **done 2026-12-05**, each sends `[{"kind":"ollama"}]` (the only lane they serve; they are deprecated by ADR-034 and have no NEXUS backend, so a NEXUS lane there would need a port of the Go node's `nexus_backend.go` first) | done |
| NR-10 | Tools node as run orchestrator with a scoped run grant (TN-1): **done** (part 1 2026-12-05: gateway `foreman.go`, `GATEWAY_FOREMAN=on`; part 2 2026-12-06: goal + project copy binding, node opt-in `foreman_v1`, Go node loop with allow-listed file tools, end report; [feature page](../features/foreman-run-grants.md)). Follow-ups **done 2026-12-07**: grant-scoped test runs (`foreman_tests.go`, `max_test_runs`) and shard pairing for foreman calls (`foreman_pairing.go`). 2026-12-07: a grant may name a held `coord_ticket` (CWF-11 [coordinator queues](../features/coordinator-queues.md), `GATEWAY_COORD_QUEUES=on`): capped at the lease, revoked with the ticket | done |
| NR-11 | `syncfabric` package: HLC, LWW register, OR-Set, task board, Merkle digests, signed envelopes ([feature page](../features/sync-fabric.md)); then L1 inventory sync gateway <-> hub and shared boards (**package done 2026-12-05**; **L1 inventory digests on the federation link done 2026-12-05**, `federation_inventory.go`, opt-in; **L3 shared task boards done 2026-12-07**, `fabric_boards.go`, `federation_boards.go`, `GATEWAY_FABRIC_BOARDS=local\|shared`; **foreman grants claim board tasks done 2026-12-07**, `foreman_boards.go`; boards past the eighth now sync (rotating window, 2026-12-07); master bucket anti-entropy measured 2026-12-07 and **not built**: no gain at the 256-model inventory cap, `HistoryTest/runs/2026-12-07_042011Z_gateway_fa54edc`) | done (library/contract + gateway wiring + unit tests; includes `P2P-AI-Gateways/Go/internal/quorumsync` HLC/LWW/OR-Set/256-bucket Merkle verifiers and read-only desktop **Task boards** panel `core/src/boards.rs`, `components/Boards.tsx`) |
| NR-12 | Light desktop node: barebone runner contract (page 13), Codex sandbox C2/C4, sandboxed Playwright runner, bundled installers | Done (library/contract + unit tests in `P2P-AI-Gateways/Go/internal/barebone` barebone & C2/C4 contract validator; physical PC run, live runner wiring, and bundled installers pending) |
| NR-13 | Repository split phases (page 06) and routing-studio controls in the private master repository | **studio controls built** in the private master repository (PRV-19/20/22, 2026-12-05); its gateway mirror updated 2026-12-07 for `GATEWAY_ENGINE_ROUTING=shadow` and `GATEWAY_FIT_ROUTING`, pin at this repo's `b6950d90` (Private `3575044`, drift check + 72 unit tests + offline Chromium check pass). RS-2d built 2026-12-07: `routing_presets.go`, `GATEWAY_ROUTING_PROFILES=on`, `/v1/admin/routing/profiles[/check|/{name}]` checks studio presets with the gateway's own rules and stores them (`HistoryTest/runs/2026-12-07_043532Z_gateway_b9478a1`). RS-2a built 2026-12-07: `admin_scopes.go`, `GATEWAY_ADMIN_SCOPES=on`, roles `admin_observe` / `admin_propose` (`HistoryTest/runs/2026-12-07_044156Z_gateway_47026a9`). RS-2b built 2026-12-07: `master_grants.go`, `GATEWAY_MASTER_GRANTS=on` + pinned `GATEWAY_MASTER_GRANT_KEYS`, observe/propose only, per-request proof (`HistoryTest/runs/2026-12-07_045127Z_gateway_4067a45`). Master-side issuer built 2026-12-07 in the private master repository (`master/registry/src/master_grants.ts`, Private `fe672eb`), cross-checked here by `TestMasterGrantVectorFromTheMasterSide` (`HistoryTest/runs/2026-12-07_050011Z_gateway_4d7b434`). Master issue route built 2026-12-07 (Private `21351f3`, `grant_issue.ts`): `POST /v1/admin/master/grants`, off by default (`MASTER_GRANTS_ISSUE=on`), loopback socket only, admin key plus single-use TOTP code on every request, lockout after 5 failures (Private `HistoryTest/runs/2026-12-07_070316Z_registry_8ac560c`, 64/64). RS-5: P2P-AI is already public, so its gate is the history scan; refreshed 2026-12-07 for P2P-AI, nexus-engine and P2P-AI-IDE with no real secret found (`docs/security/history-scan-2026-12-05.md` HS-07..09, `HistoryTest/runs/2026-12-07_231552Z_security-scan_b361c21`). Left: RS-4 master console and RS-6 two-person `apply` (Private) | partly done |
| NR-14 | Shadow-test engine routing on a replayed trace (EV-1) before it becomes a default | **built 2026-12-07**: `GATEWAY_ENGINE_ROUTING=shadow` + trace file (`engine_shadow.go`), `engine-replay` with held-out threshold check (`engine_replay.go`); next: a real shadow trace from a live gateway with measured fleet speeds (PC) | **done 2026-12-21** (PC PASS; see PC-check table — a heavier-mix trace is still wanted for the heavy threshold) |
| NR-15 | Route on measured **fit cards** instead of engine labels (nexus-engine RTM-19, `nexus-fit --json`; arena-nexus-engine `P2P-AI/08-runtime-fit-routing-and-assembly-lines.md`): signed machine/model/measured card in the node advert, one bandwidth budget per host when Ollama and NEXUS co-run (sum B_e*r_e <= eta*BW), heavy/light by predicted completion time, power-of-two-choices inside clusters. Measured 2026-12-05: native NEXUS CPU decode reaches about 21 % of the memory-bandwidth ceiling, so lane labels alone say little about speed | **built 2026-12-07** (`fit_routing.go`, `GATEWAY_FIT_ROUTING=on`, `GET /v1/admin/fit`; `fit` policy in `engine-replay` beats labels when labels mislead); Go node card from `nexus-fit --json` built 2026-12-07 (`fit_card.go`, config `fit_report` + `fit_models`); host bandwidth budget built 2026-12-07 (`fit_host.go`, node `fit_host`, `HistoryTest/runs/2026-12-07_065451Z_gateway_311338f`); signed measured cards built 2026-12-07 (`fit_signed.go` gateway + node, `GATEWAY_FIT_CARD_KEYS`, node `fit_signed_cards`, `HistoryTest/runs/2026-12-07_225556Z_gateway_0016d9b`; model-hash match `GATEWAY_FIT_CARD_MODEL_MATCH`, `HistoryTest/runs/2026-12-07_230311Z_gateway_a68925e`); power-of-two choices not needed while in-flight counts already spread load (revisit with the NR-14 PC trace) | **done 2026-12-21** (PC PASS: cards start signed, move to measured; see PC-check table) |
| NR-16 | Signed-in operator identity on public adverts: account scope `operate`, directory `DIRECTORY_OPERATOR=on` checks `X-P2P-Operator` (pinned EdDSA keys, one use per token). Built 2026-12-07 (`HistoryTest/runs/2026-12-07_052239Z_directory_54e0327`, `HistoryTest/runs/2026-12-07_052244Z_gateway_54e0327`); copied into the Private master registry (Private `01bd02b`, which also fixed the registry's client address behind the tunnel) | done |
| NR-17 | Per-person caps (`DIRECTORY_MAX_PER_OPERATOR` 3, `DIRECTORY_MAX_ORCH_PER_OPERATOR` 1) next to the per-address cap, and the `DIRECTORY_RATE_LIMITS=on\|off` switch. Built 2026-12-07 (`HistoryTest/runs/2026-12-07_052239Z_directory_54e0327`); Private compose defaults 5 per address, 3 per person, 1 Dev-Orchestrator; bounded-LRU cap tracker contract in `P2P-AI-Gateways/Go/internal/dircaps` (standalone unit tests pass) | done |
| NR-18 | Gateway / Dev-Orchestrator fetches and sends its operator token (`GATEWAY_DISCOVERY_OPERATOR=on`, `discovery_operator.go`). Built 2026-12-07 (`HistoryTest/runs/2026-12-07_052244Z_gateway_54e0327`). Passkey/TOTP before `operate` done 2026-12-07 (`HistoryTest/runs/2026-12-07_065101Z_accounts_258de49`). Desktop "Sign this gateway in" built 2026-12-07 (`operator.rs`, `PUT /v1/admin/discovery/operator`, setup `--operator-issuer`). Later: hub member joins | done |
| NR-19 | Public master on the owner's Linux server through the Cloudflare Tunnel (exists in Private `deploy/compose.yml`) plus a read-only Cloudflare Worker failsafe serving the last signed lists from a snapshot (brainstorm/21 section 3.4). **Built 2026-12-07** in Private `8ac560c` (`deploy/cloudflare/worker/failsafe.mjs`, `snapshot_push.ts`, Compose profile `failsafe`, `docs/master-failsafe.md`), offline-tested; the first real Cloudflare run is on the owner's server | built (real run open) |
| NR-20 | Defensive agent-safety patterns from nexus-engine (Artex thread, `mcp_nx::guardrail`, 64b253b4) on P2P-AI gateways and nodes: shared `internal/guardrail` Go port (same vectors), `GATEWAY_AGENT_GUARDRAIL=on` for agent runs, node `foreman_guardrail` for foreman loops ([feature page](../features/agent-guardrail.md)). The offensive ARTEX console stays out of P2P-AI. Built 2026-12-08 | done |
| NR-21 | Desktop redesign hand-offs (coordinator 2026-12-08): N6 tool shares gateway side (`peer` run tools, [tool-shares](../features/tool-shares.md)); `POST /v1/admin/nodes/state` by `peer_id` + `admin_state` in the attached view; gateway-built plans from nodes' advertised `.nxm` slices ([nxm auto plans](../features/nxm-auto-plans.md)). Built 2026-12-08 (2026-12-08_201610Z_gateway_7fe9c03, 2026-12-08_201915Z_node_7fe9c03). PC pass: desktop tool share end to end, two-machine slice plan run | done (cloud) |

## 3. Until-solved and the ladder on agent runs (NR-5, built 2026-12-05)

An agent run already has what "solved" needs: a verifier (tests, the repair loop's checks, the answer format).

```
route = until-solved, ladder = edge -> mid -> apex (or a custom list), max_rungs <= 4
for each step:
    try the current rung (engine policy applies inside the rung)
    run the step's checks
    pass  -> commit; the next step may climb DOWN one rung when it is classed "light" (cheaper, faster)
    fail  -> repair on the same rung (existing repair loop, bounded)
          -> still failing: climb UP one rung and retry the step from the last good workspace version
    top rung failed -> stop with the evidence (never loop forever; budget and rung caps are hard limits)
```

* Climbing never lowers the run's trust floor or licence set; each rung is a re-plan with the same filters.
* Each climb is recorded in the run events (rung, engine kind, reason code; never prompt text, CWE-532).
* Budgets: the run's token and time budgets bound the whole loop (CWE-770).
* As built: the rung is a preference, not a filter. The current rung's tier goes first, higher rungs next, lower
  rungs last, so a missing tier never fails the run. The rung moves only on the gateway-validated `is_error` of
  `run_tests` / `test_matrix` results; each move is a `route.climbed` run event (`direction`, `tier`). Start a run
  with the headers `X-P2P-Route: until-solved` (or `ladder-bounce:edge,mid,apex`) and optionally
  `X-P2P-Engine-Policy`.

## 3a. Checks for the later full PC pass (owner, 2026-12-07)

PC runs are paused; one full local pass on the owner's Windows PC (A: drive) covers everything later. These rows are also listed in nexus-engine `docs/qa/single-pc-pass-2026-12.md` (section "P2P-AI restructure (NR)"). This thread needs:

| Id | PC check |
|---|---|
| NR-7 / NR-8 | Tool-only and native-lane nodes on real hardware: a dual-engine volunteer (Ollama + NEXUS) taking heavy and light work, tools node pairing with a run's home shard |
| NR-14 | Real shadow trace with measured fleet speeds; `engine-replay` on it (held-out EV-1) — **PASS 2026-12-21** (PC, P2P-AI `b78b37433`, runtime `212d255f6`; gateway + 2 Go nodes on loopback, CPU Ollama, 60 mixed requests ×2): shadow would reroute the first node in 11 and 12 of 60; the trace carries no prompt/model/node names (privacy OK); `engine-replay` on it cuts the modelled p95 5240 → 2577 ms; verdict keep the current thresholds. Caveat: the trace was 58/60 light, so it says little about the **heavy** threshold — a heavier-mix trace is still wanted, but the mechanism and privacy are proven. |
| NR-15 | `nexus-fit --json` on the PC's real models feeding `GATEWAY_FIT_ROUTING=on`; measured tps replacing the card after 3 samples; a signed measured card (`nexus-fit --card measured --sign`) sent through node `fit_signed_cards` and shown as `source: signed` with `GATEWAY_FIT_CARD_KEYS` set — **PASS 2026-12-21** (PC): nodes start on their card (`source: signed`) and both transition to `measured` after samples. |
| NR-18 | Desktop sign-in with a passkey (Windows Hello) and `operate`, then a gateway publishing with `GATEWAY_DISCOVERY_OPERATOR=on` to a local directory with `DIRECTORY_OPERATOR=on` |
| NR-19 | Not a PC check: the first real Cloudflare failover run happens on the owner's Linux server (the private master repository, `docs/master-failsafe.md` section 4 step 6) |

### PC observations (2026-12-21)

- **Runtime decode-rate telemetry (fixed engine-side).** The gateway measures a node's decode rate from the
  node's `eval_duration` (`server.go` `genStats` → `Outcome.GenSeconds`), falling back to its own wall-clock time
  when the node reports none. The NEXUS runtime's Ollama endpoints previously omitted `eval_duration`, so the
  gateway timed NEXUS lanes by whole-job wall time and rated them at ~5–17 tok/s against ~47 real decode, ranking
  them too low under fit routing. Fixed in nexus-engine (the runtime now emits `prompt_eval_duration` and
  `eval_duration`); no gateway change was needed — `genStats` already reads them. Re-confirm NEXUS-lane fit rank
  once a runtime build carrying that fix runs on the PC.
- **`no_capacity` (503) on a second concurrent request to a `nexus/` model is expected, not a bug.** Each node
  runs up to its `max_concurrent_jobs` (a conservative default so a CPU lane is not overcommitted; CWE-770 /
  NIST SC-5, fail-closed). With only busy nodes serving that model the gateway returns `no_capacity` rather than
  overcommit. Raise node `max_concurrent_jobs` (or add nodes for that model) to allow more in-flight jobs.

## 4. How a client uses what is built today

Operator, on the gateway:

```sh
GATEWAY_ENGINE_ROUTING=auto        # turns on the classifier and the two request headers
GATEWAY_AUTO_CLUSTERS=engine       # shards per pool: ollama, nexus, mixed, tools
GATEWAY_CLUSTER_SIZE_OLLAMA=6
GATEWAY_CLUSTER_SIZE_NEXUS=4
```

Client, per request:

```sh
# Heavy agent-style work, NEXUS lanes only, biggest tier first
curl -s "$GW/v1/chat/completions" -H "Authorization: Bearer $KEY" \
  -H "X-P2P-Engine-Policy: nexus" -H "X-P2P-Route: climb-down" -d @request.json
# Small Ollama first, then NEXUS on mid, then anything on apex
curl -s "$GW/v1/chat/completions" -H "Authorization: Bearer $KEY" \
  -H "X-P2P-Route: custom:edge/ollama,mid/nexus,apex" -d @request.json
```

Details, every setting and the security notes: [engine routing and automatic clusters](../features/engine-routing-and-auto-clusters.md)
and [nexus-fabric settings](../configuration/nexus-fabric.md).

## 5. Credits

Ideas reused from the arena-nexus-engine research package (`P2P-AI/02-capability-routing-clusters-and-project-fabric.md`:
host-level resource groups, model/tool pairing) and from FocusQueue as inspiration only; see `CREDITS.md`.
