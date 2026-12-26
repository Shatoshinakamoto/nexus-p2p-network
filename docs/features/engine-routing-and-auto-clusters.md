# Engine lanes, engine routing, routing modes and automatic clusters

<!--
  Purpose: feature page for the NEXUS-node restructure items NR-1 to NR-4 (docs/restructure/NEXUS-NODES-RESTRUCTURE.md).
  Covers gateway files engine_lanes.go, engine_routing.go, route_ladder.go, autocluster.go, nexus_fabric_config.go and
  the Go node's engine_lanes.go. Designs: docs/brainstorm/04 (NX-1, NX-2) and 05 (ADR-042).
-->

## 1. Overview

Volunteers can now say which **engine lanes** they offer: plain Ollama ("bruteforce" dense models), the NEXUS
Engine proxy in front of that same Ollama, the native NEXUS runtime (ternary and Mamba-hybrid models) and NEXUS
slice swarms. The gateway uses this to:

* show NEXUS capacity separately from Ollama capacity (admin status: `engine_lanes`, `engine_pool`);
* send **heavy** requests (long prompts, many tools, contexts past 32k) to NEXUS lanes first and **light** ones to
  Ollama first, or follow an explicit **engine policy** from the client;
* walk the VRAM **tier ladder** up, down or along a **custom route**;
* put volunteers into **automatic clusters** (shards) by engine pool and trust class, opening new shards as
  volunteers join and merging shards that stay small.

All of it is **off by default**. With the default settings the gateway behaves exactly as before.

## 2. How it works

```mermaid
flowchart LR
  N["Node capabilities<br/>engines list"] --> L["engine_lanes.go<br/>bounded lanes + pool"]
  L --> R["Registry node entry"]
  R --> A["autocluster.go<br/>tier x pool x trust x shard"]
  Q["Chat request"] --> P["plan(): trust, requirements,<br/>licence, federation filters"]
  P --> E["engine_routing.go<br/>policy / heavy-light reorder"]
  E --> D["route_ladder.go<br/>climb-up / climb-down / custom"]
  D --> F["failover list -> node"]
```

**Lanes.** The node's `engines` list holds up to four entries `{kind, front_of?, slots?, features[]}`. Kinds are
`ollama`, `nexus-proxy`, `nexus-native`, `nexus-swarm`. A node that sends no list gets lanes derived from its older
`model_engine` field, so every existing node keeps working. A proxy lane always implies the Ollama it fronts.

**Pools.** `tools` (role tools, no model), `mixed` (a native/swarm NEXUS residency next to Ollama: one member, one
memory budget, never counted twice), `nexus` (any NEXUS lane, including the proxy), `ollama` (everything else).

**Heaviness.** `h = 0.35·min(1, log2(1+prompt/2048)/4) + 0.25·min(1, tools/8) + 0.20·[agent run] + 0.10·[steering] +
0.10·[context ≥ 32768]`, where "context" is the requested `num_ctx` **or the prompt itself** (since 2026-12-06,
P11-1: a 100k-token document sent with the default `num_ctx` used to score at most 0.35 and could never be heavy).
`h ≥ 0.45` is heavy (compared with a 1e-9 tolerance, so the binary64 sum 0.35 + 0.10 = 0.44999… counts), `h ≤ 0.30` light, the band between is neutral (order unchanged, a
hysteresis so runs do not bounce between engines). Heavy: inside each tier, native/swarm first, then proxy, then
Ollama. Light: plain Ollama first, then mixed hosts, then NEXUS-only nodes. Tier order is never changed by the
classifier.

**Engine policy** (`X-P2P-Engine-Policy`): `auto` (classifier), `ollama`, `nexus`, `nexus-proxy`, `nexus-native`,
`nexus-slice` (narrow to those lanes), `mixed` (alternate NEXUS and Ollama nodes inside each tier, so failover tries
the other engine next).

**Route** (`X-P2P-Route`): `climb-up` (smallest capable tier first), `climb-down` (biggest first),
`custom:STEP,...` with STEP `tier`, `tier/engine` or `*/engine`, up to 8 steps; nodes go to the first step they
match and nodes matching no step are dropped.

**Automatic clusters.** Key = (VRAM tier, pool, trust class `public`/`private`). A new node joins the least-filled
shard of its key with room (ties: lowest number), or opens shard `max+1` (numbers never reused). Nodes that leave or
go offline leave their shard; empty shards are retired. A shard under `MERGE_BELOW × size` for `MERGE_AFTER`
seconds folds into the smallest sibling with room (newest shards fold first); a shard with a busy member waits. Every
`REBALANCE_SEC`, the newest idle member of the biggest shard moves to the smallest when they differ by more than 2.
`Node.Cluster` (the tier) does not change, so tier routing is untouched; the shard is a separate label
(`mid-nexus-public-2`).

**Shard routing (NR-6).** An agent run's first model call fixes its home shard; later calls put that shard first
inside each tier (`run_route.go`). The project the run works on remembers the home shard, and when its workspace copy
is (re)started the gateway prefers, among peers that already passed every check, an idle node in the home shard,
then an idle node in the *paired tools shard* (model shard number *i* of a trust class pairs with that class's tools
shard number ((*i*−1) mod count), same tier first), then the least busy as before (`tools_pairing.go`). An idle peer
always beats a busy one. Under `total` mode tools and model nodes share shards, so the home shard itself holds them.

**Shards in federation adverts (NR-6).** A hub that runs automatic clusters adds `shards_v1` to its hello features; a
member that also runs them adds `shards` to its capacity record: one entry per family, e.g.
`{"tier":"mid","pool":"nexus","trust_class":"public","shards":2,"members":7,"free":1}`. The hub shows it under each
member's `capacity` in `GET /v1/admin/federation/members`.

**Hub-side routing on member shards (2026-12-07, `federation_hub_shard_route.go`).** On a hub with automatic
clusters on, member gateways inside each tier are ordered by these summaries: first members with a shard family of the
request's trust class (`public` for public requests, `private` for trusted/private ones) that has a free place, then
members whose families of that class are full, then members with no summary or only the other class. The hub's own
nodes keep their positions, no member is added or removed and nothing moves across tiers. It runs before project
placement (`X-P2P-Project`), so a project's placed members still come first. Tests:
`federation_hub_shard_route_test.go`.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A node lies about its lanes to attract work | Lanes only reorder or narrow nodes that already passed trust, approval, requirement, licence and capacity filters; they grant nothing. Parity (native = original) still comes only from the gateway's pass list | NIST AC-4, AC-6, CWE-345 |
| Hostile capability input | Allow-listed kinds; feature words `^[a-z0-9][a-z0-9-]{0,31}$`; caps of 4 lanes, 16 features, 256 slots; floods fall back to the legacy derivation | CWE-20, CWE-400 |
| Log or admin-UI injection | Nothing node-provided is logged; status shows allow-listed words only; header refusals never echo the header | CWE-117, CWE-79 |
| Mixing trust levels through auto-created shards | Trust class is part of the shard key | NIST AC-4 |
| Unbounded shard creation, flapping | Shard cap per key (default 64), merge hysteresis, no moves of busy nodes | CWE-770, NIST SC-5 |
| A client widens its routing | Policies and routes only narrow or reorder the planned set; tier names and engine words allow-listed; 256-byte, 8-step cap | NIST AC-4, CWE-20 |
| A pairing places a copy on a node that should not get it | Pairing ranks only peers that already passed approval, trust, OS, backend, size and origin checks inside `startSync`; trust class is part of both shard keys | NIST AC-4 |
| Shard adverts leak member topology or attack the hub | Members send per-family counts only (no node names, ids or addresses); the hub allow-lists keys, pools, trust classes and the tier pattern, bounds counts and entries (64), refuses the whole record on any fault, and never derives trust, entries or quota from it; sent only after both sides opt in | NIST AC-21, SC-7, CWE-200, CWE-20, CWE-770 |
| Double counting a dual-engine host | `mixed` pool counts the host once; one ledger per device with per-engine slots (NR-7, [dual-engine-slot-split.md](dual-engine-slot-split.md)) | CWE-400 |

Standards applied: NIST SP 800-218 PW.1/PW.5/PW.8, SP 800-53 AC-4, AC-6, SC-5, SI-10; OWASP ASVS V5.1; CWE Top 25
items CWE-20, CWE-400. Writing code to these controls is not a formal compliance assessment.

## 4. How to use it

1. Turn the features on (see [nexus-fabric settings](../configuration/nexus-fabric.md)):
   `GATEWAY_ENGINE_ROUTING=auto`, `GATEWAY_AUTO_CLUSTERS=engine`, sizes as wanted. Restart the gateway.
2. Nodes: the Go node sends `engines` automatically (Ollama, plus `nexus-proxy` while the NEXUS proxy is in use).
   Other node languages are read as `ollama` until NR-9.
3. Check `GET /v1/admin/status`: each node has `engine_lanes`, `engine_pool` and `shard`; the top level has
   `shards` with sizes, free places and members.
4. Clients add `X-P2P-Engine-Policy` and/or `X-P2P-Route` to chat requests (examples in the
   [restructure plan](../restructure/NEXUS-NODES-RESTRUCTURE.md) section 4).

## 5. Dependencies

Standard library only (Go 1.27.4 toolchain as pinned in `go.mod`). No new third-party module; nothing to CVE-check
beyond the existing module set (`govulncheck -scan symbol ./...`).

## 6. Limitations and known risks

* Engine routing covers plain chat requests and, from NR-5, agent runs (headers on the run-start request:
  policies, climb/custom routes, and the run-only `until-solved[:tiers]` / `ladder-bounce[:tiers]`, `run_route.go`).
* `until-solved-index[:tiers]` (P11-4, `ladder_index.go`) uses built-in priors (rung cost 4^r, pass rates easy
  0.90-0.99 and hard 0.05-0.90 over four rungs, resampled for other ladder lengths, overhead V = 4, prior 50 % easy).
  They come from the pass-11 model, not from real route records. In a seeded simulation under those priors it costs
  19 % less per solved task than the fixed two-failure rule (`TestIndexBeatsFixedTwoFailureRule`). Real runs can
  differ, so it stays opt-in until a PC eval compares the two on the same tasks.
  Runs started by Autopilot missions carry no headers and keep ADR-038's tool-run preference.
* Shard routing: agent runs stick to a home shard and project copies pair with it (NR-6, auto clusters on); plain chat requests do not use shards. Pairing learns a project's home from its runs, so a project's first copy (before any run) is placed by load only. Hubs show member shards and route on them inside each tier via `federation_hub_shard_route.go` (built 2026-12-07); real multi-host PC hub/member trials remain open (`PRC-G-18`).
* The heaviness weights are starting points; `NR-14` shadow replay (`engine_shadow.go`, `engine_replay.go`) is built, and weights must be tuned on a replayed real PC trace ([NEXUS-NODES-RESTRUCTURE.md](../restructure/NEXUS-NODES-RESTRUCTURE.md) §3a) before `auto` becomes a recommended default.
* The Go node sends a `nexus-native` lane when its native NEXUS lane is configured and up (NR-8, 2026-12-07,
  [nexus-native-lane.md](nexus-native-lane.md)); its `nexus/` models route only when the gateway's pass list confirms
  them. `nexus-swarm` lanes wait for ADR-038 E10, so `nexus-slice` policies find no Go nodes yet.
* In Redis shared mode each replica keeps its own shard book (attached nodes are replica-local anyway).

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Start-up error `GATEWAY_AUTO_CLUSTERS must be off, engine or total` | Typo in the value |
| 400 `X-P2P-Engine-Policy must be ...` / `X-P2P-Route ...` | Header word not allow-listed, unknown tier name in a custom step, or more than 8 steps |
| 503 no eligible node with a policy | The policy narrowed the set to nothing (for example `nexus-native` with no native nodes). Use `auto` or `nexus` |
| Node has no `shard` | Feature off, node offline, distributed head, federation member, or the key is at `GATEWAY_CLUSTER_MAX_SHARDS` (one log line per key) |
| Headers seem ignored | `GATEWAY_ENGINE_ROUTING` is off (default) |

## 8. Test evidence

* Gateway unit tests `nexus_fabric_test.go` (lanes incl. hostile input, pools, classifier, policies, routes incl.
  header-injection strings, settings, shards incl. a 500-event attach/leave/trust trace) and node tests
  `engine_lanes_test.go`; full gateway and node module suites. Archived runs: `HistoryTest/runs/2026-12-05_142122Z_gateway_37f62c3` (gateway, pass),
  `HistoryTest/runs/2026-12-05_142355Z_node-go_37f62c3` (Go node, pass), `HistoryTest/runs/2026-12-05_142438Z_gateway_37f62c3`
  (govulncheck, no vulnerabilities found).
* NR-6 part 2 (`tools_pairing_test.go`: pairing spread and trust class, rank and idle-first order, run → project
  home and bounds, aggregate-only adverts, 15 hostile advert shapes, hub/member negotiation in all three on/off
  combinations): `HistoryTest/runs/2026-12-05_145308Z_gateway_267c79b` (full gateway suite and `go vet`, pass).
