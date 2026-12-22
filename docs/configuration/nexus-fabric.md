# Gateway settings: engine routing and automatic clusters (`GATEWAY_ENGINE_ROUTING`, `GATEWAY_AUTO_CLUSTERS`, `GATEWAY_CLUSTER_*`)

<!--
  Purpose: every setting read by P2P-AI-Gateways/Go/internal/gateway/nexus_fabric_config.go.
  Feature page: docs/features/engine-routing-and-auto-clusters.md.
-->

**Location and format.** Environment variables of the Go gateway (same mechanism as every other `GATEWAY_*`
setting, see [gateway-settings-env.md](gateway-settings-env.md); `*_FILE` secret indirection is not needed, none of
these is a secret). Read once at start-up; change them by restarting the gateway. An invalid value stops start-up
(fail closed). With every setting at its default, behaviour is identical to gateways without this feature.

| Name | Type | Default | Allowed | Required | Description | Security impact / recommended |
|---|---|---|---|---|---|---|
| `GATEWAY_ENGINE_ROUTING` | word | `off` | `off`, `auto`, `shadow` | no | `auto` turns on the heavy/light classifier and the `X-P2P-Engine-Policy` and `X-P2P-Route` request headers; `shadow` (NR-14) routes as `off` and records what `auto` would do ([shadow and replay](../features/engine-routing-shadow-and-replay.md)) | Only reorders/narrows planned nodes (NIST AC-4). `off` until EV-1 trace tuning; then `auto` |
| `GATEWAY_AUTO_CLUSTERS` | word | `off` | `off`, `engine`, `total` | no | `engine`: shards per pool (ollama, nexus, mixed, tools). `total`: one pool `any` | Trust class is always part of the key |
| `GATEWAY_CLUSTER_SIZE_OLLAMA` | int | 8 | 1..256 | no | Shard size for the ollama pool (engine mode) | Smaller shards = smaller blast radius |
| `GATEWAY_CLUSTER_SIZE_NEXUS` | int | 8 | 1..256 | no | Shard size for the nexus pool (engine mode) | — |
| `GATEWAY_CLUSTER_SIZE_MIXED` | int | = NEXUS size | 1..256 | no | Shard size for dual-engine hosts (engine mode) | Host counted once (CWE-400) |
| `GATEWAY_CLUSTER_SIZE_TOOLS` | int | 8 | 1..256 | no | Shard size for tool-only nodes (engine mode) | — |
| `GATEWAY_CLUSTER_SIZE_TOTAL` | int | 8 | 1..256 | no | Shard size in total mode | — |
| `GATEWAY_CLUSTER_MERGE_BELOW` | float | 0.5 | 0.1..0.9 | no | A shard under this fraction of its size merges after the wait below | Hysteresis against flapping (SC-5) |
| `GATEWAY_CLUSTER_MERGE_AFTER` | seconds | 900 | 0..86400 | no | How long a shard must stay small before it merges | 0 only for tests |
| `GATEWAY_CLUSTER_MAX_SHARDS` | int | 64 | 1..1024 | no | Shards per (tier, pool, trust class); beyond it new nodes stay unplaced (still routed by tier) | Bounds state (CWE-770) |
| `GATEWAY_CLUSTER_REBALANCE_SEC` | seconds | 900 | 60..86400 | no | How often uneven shards are evened out (one idle move per pool) | Busy nodes never move |
| `GATEWAY_FABRIC_INVENTORY_SYNC` | off\|on | off | off, on | no | NR-11: send federation capacity records as an inventory digest while unchanged (both hub and member must be on; [sync fabric](../features/sync-fabric.md)) | The hub recomputes every root and reuses only data it validated in the same session (CWE-345) |
| `GATEWAY_FABRIC_BOARDS` | off\|local\|shared | off | off, local, shared | no | NR-11: CRDT task boards for admins (`local`); `shared` also syncs boards an admin shared over the federation link (hub and member must both be `shared`; [sync fabric](../features/sync-fabric.md)) | Per-board opt-in; trusted members only; signed, sequenced, capped (NIST AC-4, CWE-345, CWE-400). Secure default: off, or local unless two Dev-Orchestrators must share work |
| `GATEWAY_FABRIC_BOARDS_FILE` | path | (empty) | writable file path | no | Keeps boards across restarts (mode 0600, atomic replace); empty keeps them in memory | Holds work plans: protect like other gateway state; a corrupt file fails closed (503) |
| `GATEWAY_ENGINE_SHADOW_FILE` | path | (empty) | writable file path | no | With `shadow`: JSONL trace of request features for `engine-replay` | Counts only (no text or ids), 0600, append-only, stops at 64 MiB (CWE-532, CWE-400) |
| `GATEWAY_FIT_ROUTING` | off\|on | off | off, on | no | NR-15: order each tier by predicted completion time from node fit cards and the gateway's own per-model measurements ([fit-card routing](../features/fit-card-routing.md)) | Reorders inside a tier only after trust/licence filters; overstated cards discounted by measurement (NIST AC-4, CWE-345) |
| `GATEWAY_FIT_CARD_KEYS` | string | empty | 1-32 comma-separated 64-hex Ed25519 public keys | no | NR-15: signers whose `nexus-fit-card-v1` measured cards replace a node's own claim ([fit-card routing](../features/fit-card-routing.md)); empty = signed cards ignored; a bad value stops the start | Pin only keys you trust to measure honestly (NIST AC-3, SI-7); a card still only reorders inside a tier |
| `GATEWAY_FIT_CARD_MODEL_MATCH` | off\|report\|require | report | off, report, require | no | NR-15: compare a signed card's `model_sha256` with the node's reported digest; `require` applies only matching cards | `require` is the strict choice for NEXUS native-lane fleets (CWE-345); Ollama digests never match, so keep `report` there |
| `GATEWAY_AGENT_GUARDRAIL` | off\|on | off | off, on | no | Run-level agent guardrail for agent runs: budgets, approval threshold, host scope, hash-chained `tool.guard` decisions ([agent guardrail](../features/agent-guardrail.md)) | `on` recommended for shared gateways (NIST AC-3, AU-10) |
| `GATEWAY_TOOL_SHARES` | off\|on | off | off, on | no | N6 tool shares: `/v1/tool-shares` routes and the `peer` run tool kind ([tool shares](../features/tool-shares.md)) | Off unless members should lend local tools; shared write tools still need approvals (NIST CM-7, AC-3) |
| `GATEWAY_NXM_PLANS` | off\|on | off | off, on | no | `POST /v1/admin/plans/auto`: sign a layer-split plan from nodes' advertised `.nxm` slices; needs `GATEWAY_PLAN_KEY_FILE` ([nxm auto plans](../features/nxm-auto-plans.md)) | Admin only; claims only pick peers, workers verify the plan (CM-7, AC-6) |
| `GATEWAY_EMBODIED_COMMONS` | off\|on | off | off, on | no | EMB-40..42 skill and atlas commons: `/v1/embodied/*` publish, fetch, replay votes, warnings ([embodied commons](../features/embodied-commons.md)) | Off unless the gateway should hold NEXUS packs; packs are verified, consumers still decide trust (NIST CM-7, SI-7) |
| `GATEWAY_EMBODIED_COMMONS_DIR` | path | empty | owner-only folder | no | Keep packs and votes on disk (`packs/<id>.json`, `index.json`); empty = memory only | Owner-only; a changed file stops the start (CWE-732, CWE-636) |
| `GATEWAY_HUB` | off\|on | off | off, on | no | CSH-14 community sharing hub: `/v1/hub/*` signed nexus-share listings, search, node sync and provider leases ([community hub](../features/community-hub.md)) | Off unless the gateway should list community packages; manifests and leases are verified, readers still decide trust (NIST CM-7, SI-7) |
| `GATEWAY_HUB_DIR` | path | empty | owner-only folder | no | Keep manifests and leases on disk (`manifests/<cid>.json`, `index.json`); empty = memory only | Owner-only; a changed manifest stops the start (CWE-732, CWE-636) |
| `GATEWAY_HUB_MIRROR` | off\|on | off | off, on | no | CSH-14 package mirrors: admins upload a listed package's CAR (`PUT /v1/hub/listings/{cid}/car`) and the gateway serves it. Needs `GATEWAY_HUB=on` and `GATEWAY_HUB_DIR` ([community hub](../features/community-hub.md) section 14) | Off by default: hosting bytes is an operator choice; every block, the signed root and completeness are checked before storing; licence rules for models and datasets (NIST CM-7, SI-7, CWE-345) |
| `GATEWAY_HUB_MIRROR_MAX_GB` | int | 20 | 1..100000 | no | Byte cap of the mirror store (`<GATEWAY_HUB_DIR>/mirror/blocks`) | Uploads that would pass the cap are refused with 507 and leave nothing behind (CWE-400) |
| `GATEWAY_HUB_FEDERATION` | off\|share\|accept\|both | off | off, share, accept, both | no | CSH-15 member side: share sends this gateway's own hub listings and their leases to the federation hub; accept stores listings other trusted members shared (memory only, shown with `from`). Needs `GATEWAY_HUB=on` ([community hub](../features/community-hub.md) section 9) | Every record verified again on receipt; learned listings never re-shared (CWE-347, CWE-400) |
| `GATEWAY_HUB_FEDERATION_HUB` | off\|on | off | off, on | no | CSH-15 hub side: relay hub listings between trusted members (`POST /v1/member/hub`, hello feature `hub_v1`) | Trusted members only, stateless relay, one call per member per minute (NIST AC-3, CWE-770) |
| `GATEWAY_HUB_REVOCATIONS_URL` | URL | empty | https URL (http only on loopback), no user info, query or fragment | with `_KEY` | CSH-18: the master that signs the hub revocation list; polled at `<url>/v1/hub/revocations`. Needs `GATEWAY_HUB=on` ([community hub](../features/community-hub.md) section 12) | No redirects, TLS 1.2+, answers capped at 8 MiB (CWE-918, NIST SC-8, CWE-400) |
| `GATEWAY_HUB_REVOCATIONS_KEY` | hex | empty | 64 lowercase hex | with `_URL` | The master's hub authority public key (printed at the master's start); lists signed by any other key are refused | Pinned key, domain-separated signature (CWE-347); public, not a secret |
| `GATEWAY_HUB_REVOCATIONS_POLL_SEC` | int | 300 | 30..86400 | no | How often the list is fetched | Shorter = revokes apply sooner; an unreachable master keeps the last good list (CWE-636) |
| `GATEWAY_EMBODIED_WARN_K` | int | 5 | 3..1000 | no | Distinct reporters before an app-update warning is listed | Lower values could single out a reporter (k-anonymity, CWE-359) |
| `GATEWAY_EMBODIED_HANDS` | off\|on | off | off, on | no | EMB-43/ENW-2 remote hands relay and body directory: `/v1/embodied/hands*`, `/v1/embodied/bodies` ([remote hands](../features/embodied-hands.md)) | Off unless the gateway should relay remote-hands tasks; providers still decide by their owner's policy; state is memory only (NIST CM-7, AC-3) |
| `GATEWAY_EMBODIED_RECEIPT_LOG_KEYS` | list | empty | 1-8 comma-separated 64-hex Ed25519 keys | no | ENW-13: pinned receipt-log keys; remote-hands reputation counts a task only after its receipt is proven in a tree signed by one of them ([trust](../features/embodied-trust.md)) | Public keys only. Empty means no proofs are accepted and scores stay 0. A bad value stops start-up (NIST CM-6, AU-10) |
| `GATEWAY_EMBODIED_FEDERATION` | word | off | off, share, accept, both | no | ENW-1 member side: share this gateway's own pack heads through the hub and/or store heads other members shared (`GET /v1/embodied/federated`) ([commons federation](../features/embodied-commons.md#9-commons-federation-enw-1)); needs `GATEWAY_EMBODIED_COMMONS=on` | Off unless the operator wants the federation to see its packs; heads only, no bodies; learned heads never re-shared (NIST CM-7, AC-4) |
| `GATEWAY_EMBODIED_FEDERATION_HUB` | off\|on | off | off, on | no | ENW-1 hub side: verify and relay pack heads (`POST /v1/member/embodied`) | Stateless relay, signatures checked, one call per member per minute (CWE-347, CWE-770) |
| `GATEWAY_AGENT_GUARDRAIL_MAX_TURNS` | int | 0 (= 100) | 1..100000 | no | Tool calls proposed per run, refused ones included | Bounds probing (SC-5, CWE-400) |
| `GATEWAY_AGENT_GUARDRAIL_MAX_TOKENS` | int | 0 (= 1000000) | 1..1000000000 | no | Estimated tokens the model sends to tools per run | CWE-770 |
| `GATEWAY_AGENT_GUARDRAIL_MAX_SIDE_EFFECTS` | int | 0 (= 20) | -1 (none) or 1..100000 | no | Calls that change files, run code or write remotely, per run | -1 makes every run read-only |
| `GATEWAY_AGENT_GUARDRAIL_APPROVAL_AT` | readonly\|write\|destructive | destructive | the three levels | no | Calls at or above this level wait for the run owner's approval | `write` is the strict choice (OWASP LLM06) |
| `GATEWAY_AGENT_GUARDRAIL_HOSTS` | string | empty | up to 256 comma-separated host names or `*.suffix` (no IPs) | no | Set: internet tools may reach only these hosts, 8 requests burst then 1/s per host | Deny-by-default egress (CWE-918) |
| `GATEWAY_PHASE_ROUTING` | off\|on | off | off, on | no | P11-5 / P11-7: order each tier by the nodes' owner-declared hints, `power_mode` eco and `draftless_spec` ([phase routing](../features/phase-routing.md)) | Reorders inside a tier only, after trust/licence filters; hints grant nothing (NIST AC-4) |
| `GATEWAY_ROUTING_PROFILES` | off\|on | off | off, on | no | NR-13 RS-2d: admin routes that check and store routing studio presets ([routing presets](../features/routing-presets-endpoint.md)) | Admin-only; storing grants and changes nothing; closed shape, 32 presets, 16 KiB each (CWE-20, CWE-770). No admin scopes yet |
| `GATEWAY_ROUTING_PROFILES_FILE` | path | empty (memory only) | a writable path | no | Keeps stored presets across restarts | Written 0600 and atomically; an unreadable file fails closed (503) and is never overwritten (CWE-732) |
| `GATEWAY_ROUTING_SETUP_FILE` | path | (empty) | a writable path | no | ADR-039 M9/M10 routing setup: combos, `combo:auto`, decision model, NEXUS inject relay ([routing setup](../features/gateway-routing-setup.md), [file keys](gateway-routing-setup.md)) | A broken file stops start-up; PUT writes 0600 atomically; combos only narrow routing (NIST AC-4, CWE-732) |
| `GATEWAY_ADMIN_SCOPES` | off\|on | off | off, on | no | NR-13 RS-2a: keys with role `admin_observe` (read-only admin views) or `admin_propose` (plus dry runs) work ([admin scopes](../features/admin-scopes.md)) | Least privilege for dashboards and the studio; deny-by-default allow-list checked in auth (NIST AC-6, CWE-269). Off: such keys are refused everywhere |
| `GATEWAY_MASTER_GRANTS` | off\|on | off | off, on | no | NR-13 RS-2b: the owner's opt-in to master-signed `observe` / `propose` grants ([master scope grants](../features/master-scope-grants.md)); needs `GATEWAY_ADMIN_SCOPES=on` | The master can read and dry-run only, never apply (NIST AC-6) |
| `GATEWAY_MASTER_GRANT_KEYS` | 1-2 × 64 hex | empty | Ed25519 public keys | with grants on | Pinned keys that may sign grants; separate from `GATEWAY_MASTER_HUB_KEYS` | Key separation (NIST SP 800-57); a wrong key here gives that key observe access |
| `GATEWAY_MASTER_GRANTS_REVOKED` | comma list | empty | `g-<16 hex>` ids | no | Grants this gateway refuses | Owner-side revocation that survives restarts |
| `GATEWAY_FOREMAN` | off\|on | off | off, on | no | NR-10: run grants for tools nodes that run agent loops themselves ([foreman run grants](../features/foreman-run-grants.md)) | Grants are bound to one node, budgeted and revocable; calls use the owner's trust and quota (NIST AC-4, AC-6) |
| `GATEWAY_COORD_QUEUES` | off\|on | off | off, on | no | CWF-11: shared-resource queues (PC, GPU) with leases and long-poll waits; foreman grants may be tied to a held ticket ([coordinator queues](../features/coordinator-queues.md)) | Admin-only resources, owner-only tickets, bounded state, in memory (NIST AC-3, CWE-639, CWE-770); secure default off |
| `GATEWAY_COORD_QUEUES_FILE` | path | empty | absolute path | no | CWF-16: keep coordinator resources and live tickets across restarts ([coordinator queues](../features/coordinator-queues.md)) | Owner-only atomic writes; key ids only, never secrets; fail closed (503, file untouched) on any bad value, a link or >4 MiB (CWE-636, CWE-59, CWE-312). Put it on a private directory |
| `GATEWAY_BENCH` | off\|on | off | off, on | no | NBS-15: durable first-in-first-out benchmark queue, `/v1/bench/...` ([benchmark queue](../features/benchmark-queue.md)) | Off = routes 404 (NIST CM-7) |
| `GATEWAY_BENCH_QUEUE_FILE` | path | empty (memory only) | absolute path | no | Append-only queue log replayed at start | Owner-only (0600), fsync per change, hash chain + Ed25519 per line; a line that fails makes every route 503 and the file is left untouched (NIST AU-9/AU-10, CWE-636) |
| `GATEWAY_BENCH_KEY_FILE` | path | empty (ephemeral key) | absolute path | with a queue file | Ed25519 seed (64 hex) signing receipts and log lines; created 0600 when missing | Keep it with the queue file and separate from other keys (NIST SP 800-57) |
| `GATEWAY_BENCH_RESULTS_DIR` | path | empty (digests only) | absolute path | no | NBS-17: keep uploaded result records (≤ 1 MiB each) as `<sha256>.json` for the job's owner | Created 0700; files 0600 via atomic write; names are digests from the signed log, never request text (CWE-22) |
| `GATEWAY_BENCH_MAX_JOBS_PER_KEY` | int | 50 | 1-10000 | no | Unfinished jobs one key may have | Caps never reorder earlier jobs (CWE-770) |
| `GATEWAY_BENCH_LEASE_SEC` | int | 600 | 60-86400 | no | How long a shard stays with a provider between heartbeats | An expired shard returns to its original place |
| `GATEWAY_BENCH_ASSIGN` | string | random | random, fifo | no | NBS-16: random = each shard, in queue order, is offered to one capable active provider drawn with crypto/rand; fifo = whoever asks first | Keep `random` with more than one provider: the submitter cannot steer its job to a friendly provider (CWE-330) |
| `GATEWAY_BENCH_ADVERTS` | string | optional | optional, required | no | NBS-16: required = providers must post a signed capability advert before claiming; claims are bounded by it and results must be signed with its key | `required` recommended on public gateways (CWE-345) |
| `GATEWAY_BENCH_VERIFY_PERMILLE` | int | 0 (off) | 0-1000 | no | NBS-18: share of primary shards (per mille, crypto/rand) re-run by a second provider; the plan suggests 100-200 | Non-zero needs `GATEWAY_BENCH_RESULTS_DIR`; jobs then require record uploads (CWE-345) |
| `GATEWAY_BENCH_VERIFY_TOLERANCE` | int | 950 | 500-1000 | no | NBS-18: per mille of item scores that must be equal for two records to agree | Lower values let more wrong results through; keep 950 for greedy text |
| `GATEWAY_BENCH_FEDERATION` | off\|share\|accept\|both | off | off, share, accept, both | no | NBS-27 member side: share sends this gateway's own signed benchmark result records (needs `GATEWAY_BENCH_RESULTS_DIR`); accept keeps records other trusted members shared (memory only, `GET /v1/bench/federated`). Needs `GATEWAY_BENCH=on` ([benchmark queue](../features/benchmark-queue.md) "Federation") | Every record verified again on receipt (signature, canonical form); learned records never re-shared; 2,000 per origin, 10,000 and 128 MiB in total (CWE-347, CWE-400) |
| `GATEWAY_BENCH_FEDERATION_HUB` | off\|on | off | off, on | no | NBS-27 hub side: relay benchmark records between trusted members (`POST /v1/member/bench`, hello feature `bench_v1`) | Trusted members only, stateless relay, one call per member per minute (NIST AC-3, CWE-770) |
| `GATEWAY_BENCH_SHARD_ITEMS` | int | 100 | 1-100000 | no | NBS-16 auto-sharding: items per shard for Standard/Full jobs that state `items` and no `shards` (ceil(items / this), at most 256 shards) | Smaller = more, shorter leases spread over more providers (less work lost to a crash, more verification sampling units); larger = fewer providers see the model |
| `GATEWAY_BENCH_CREDIT_TOKENS` | int | 0 | 0-1000000 | no | NBS-18 follow-up (`bench_credits.go`): tokens of pending contributor credit per confirming provider key for each shard the gateway confirmed (verified, corrected or calibration_ok). 0 = off. Needs `GATEWAY_CREDITS=on`, `GATEWAY_BENCH=on` and `GATEWAY_BENCH_VERIFY_PERMILLE` > 0 (refused at start otherwise) | Only checked work earns; credit waits out `GATEWAY_CREDITS_HOLD_DAYS` and a strike voids it. Keep it modest (for example the token cost of one shard) so benchmark work does not outweigh served traffic |

> **Shared queue (NBS-15):** with `GATEWAY_REDIS_URL` set and `GATEWAY_BENCH=on`, `GATEWAY_BENCH_KEY_FILE` is required and must hold the same key on every replica (start-up refuses otherwise); the queue log, heartbeats, result records and adverts are then shared through Redis (see [benchmark-queue.md](../features/benchmark-queue.md#one-queue-across-replicas-nbs-15)). Protect Redis like the queue file: it holds the signed log and uploaded records (TLS and a password per the Redis settings page).
| `GATEWAY_BENCH_MAX_STRIKES` | int | 3 | 1-100 | no | NBS-18: strikes that quarantine a provider key until a full admin reinstates it | Lower = stricter; strikes come from tie-breaks and failed calibrations only |
| `GATEWAY_NEXUS_SWEEP` | off\|on | off | off, on | no | ADR-038 E9a: `POST /v1/nexus/sweep` sweep jobs over large texts ([sweep jobs](../features/nexus-sweep-jobs.md)) | Off = route 404 (NIST CM-7). On: any key may sweep models it is allowed to use, at its trust level; every call is rate-limited, metered and quota-checked (OWASP API4, CWE-770) |
| `GATEWAY_NEXUS_COUNCIL` | off\|on | off | off, on | no | ADR-038 E9c: `POST /v1/nexus/council` councils with NEXUS quorum rules ([councils](../features/nexus-councils.md)) | Off = route 404 (NIST CM-7). On: any key may run councils over models it is allowed to use, at its trust level; at most 18 calls each, every call rate-limited, metered and quota-checked (OWASP API4, CWE-770) |
| `GATEWAY_NEXUS_SWARM` | off\|on | off | off, on | no | ADR-038 E10: `POST /v1/nexus/swarm` sliced inference across attached nodes that share a NEXUS swarm, under gateway-signed grants ([swarm grants](../features/nexus-swarm-grants.md)) | Off = route 404 and no grant is ever signed (NIST CM-7). On: grants are single use, 10 minutes, name only the chosen members, are signed with the node-command key under a separate domain (CWE-347) and are revoked after the run; members must meet the key's trust level (NIST AC-4) |
| `GATEWAY_NEXUS_TRAINING_GRANTS` | off\|on | off | off, on | no | ADR-038 E9d: every 12 h, group approved online nodes that train the same base at the same trust level (2-16 per group) and send each group a 24 h training topic grant | Off = no training grant is signed. Groups never mix trust levels (NIST AC-4); the gateway carries no `.nxu` bytes (data minimisation) |
| `GATEWAY_COORD_QUEUES_FEDERATION` | off\|on | off | off, on | no | CWF-17: on a hub, approved trusted members may join resources created with `"shared": true` (hub announces `coord_v1`); on a member, `/v1/coord/hub/...` reaches the hub's queues ([coordinator queues](../features/coordinator-queues.md)) | Needs `GATEWAY_COORD_QUEUES=on`; members act only in their own `fm:<member>:` namespace; only shared resources; secure default off (NIST AC-3, AC-4; CWE-639) |

Size settings are validated only when `GATEWAY_AUTO_CLUSTERS` is not `off`.

**Sizing hint** (brainstorm/05 section 6): `N = max(3, ceil(slots_needed / slots_per_node))`, with `slots_needed`
from Erlang C on your measured request rate (`scripts/capacity_model.py`).

**Request headers** (only read when `GATEWAY_ENGINE_ROUTING=auto`):

| Header | Values | Effect |
|---|---|---|
| `X-P2P-Engine-Policy` | `auto`, `ollama`, `nexus`, `nexus-proxy`, `nexus-native`, `nexus-slice`, `mixed` | `auto` = classifier; `mixed` alternates engines inside a tier; others narrow to those lanes |
| `X-P2P-Route` | `climb-up`, `climb-down`, `custom:STEP[,STEP...]` (≤ 8 steps, ≤ 256 bytes; STEP = `tier`, `tier/engine`, `*/engine`) | Orders (custom: narrows) the failover list over the tier ladder |
| `X-P2P-Route` on `POST /v1/agent/runs` only | also `until-solved[:TIER,...]`, `ladder-bounce[:TIER,...]` (≤ 8 distinct configured tiers; default all tiers, smallest first) | The run's current rung tier goes first; 2 failing test results in a row climb one rung; `ladder-bounce` climbs down after a pass |
| `X-P2P-Route` on `POST /v1/agent/runs` only (P11-4, experimental) | `until-solved-index[:TIER,...]` (same tier rules) | After every test result the run moves to the rung with the lowest expected cost per success (Bayesian easy/hard estimate); it may skip rungs while failing and restarts from the cheapest rung after a pass. Built-in priors are illustrative, not fitted to real runs yet |
| `X-P2P-Route` on `POST /v1/agent/runs` only (ADR-052, opt-in) | `climb-best[:TIER,...]` (same tier rules) | Each task starts on the rung with the lowest expected climbing cost for its class, from this gateway's own test results (Beta posteriors, illustrative priors); climbs like `until-solved` ([runtime-routing.md](../features/runtime-routing.md) section 2.3) |
| `X-P2P-Task-Class` on `POST /v1/agent/runs` (with `climb-best`) | `code`, `test`, `docs`, `research`, `tool_call`; absent = any | The class whose counts pick the start rung. Anything else answers 400 |

**Annotated example** (safe placeholders, Compose `environment:` block):

```yaml
environment:
  GATEWAY_ENGINE_ROUTING: "auto"        # classifier + client engine/route headers
  GATEWAY_AUTO_CLUSTERS: "engine"       # shards per engine pool and trust class
  GATEWAY_CLUSTER_SIZE_OLLAMA: "6"      # 6 Ollama volunteers per shard
  GATEWAY_CLUSTER_SIZE_NEXUS: "4"       # 4 NEXUS volunteers per shard
  GATEWAY_CLUSTER_MERGE_AFTER: "900"    # 15 minutes small before merging
  GATEWAY_CLUSTER_MAX_SHARDS: "64"      # hard cap per pool/tier/trust class
```

## Head driver (`GATEWAY_HEAD_DRIVER*`, PRC-B-21 / PRC-C-07)
See [gateway head driver](../features/gateway-head-driver.md). Needs `GATEWAY_PLAN_KEY_FILE`.

| Key | Type | Default | Allowed | Required | Description | Security impact / recommended |
|---|---|---|---|---|---|---|
| `GATEWAY_HEAD_DRIVER` | off\|on | off | off, on | no | start and supervise the head driver; route models with approved plans to it | opt-in (CM-7) |
| `GATEWAY_HEAD_DRIVER_BIN` | path | none | clean absolute path, regular file, not group/world writable | when on | head binary | CWE-78: exec without shell |
| `GATEWAY_HEAD_DRIVER_ALLOW` | comma list | none | exact absolute paths | when on | BIN must equal one entry | no globs or prefixes (CWE-426) |
| `GATEWAY_HEAD_DRIVER_ARGS` | JSON array | none | up to 32 strings, 1024 bytes, no NUL | no | fixed argv (must include `--mode serve`; use `--prompt-format chatml`) | never built from requests |
| `GATEWAY_HEAD_DRIVER_MAX_RESTARTS` | int | 3 | 0-10 | no | consecutive crashes before refusing | CWE-400 |
| `GATEWAY_HEAD_DRIVER_COOLDOWN_S` | int | 60 | 1-3600 | no | refusal time after the cap | |
| `GATEWAY_HEAD_DRIVER_TIMEOUT_S` | int | 300 | 5-1800 | no | per-request deadline, then the child is killed | |

Admin route: `POST /v1/admin/head-driver/plans {plan_b64, trust?}` (trust: public default, trusted, private).
