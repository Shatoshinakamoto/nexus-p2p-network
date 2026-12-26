# 17 · Restructure: a registry snapshot, package seams and the public/private split

<!--
  Purpose: Pass 6 "potential restructure", grounded in measured facts about the gateway code. It proposes the
  smallest set of structural changes that (a) removes the scheduler's serial section (09 A5), (b) makes the
  scheduler swappable for the auto-clustering and NEXUS routing of 04/05, and (c) gives the P2P-AI / private master repository
  split (06) real package boundaries instead of a file-by-file cut.
  Part of the Brainstormed.md notebook.
  Trust boundaries touched (when built): the node registry (all routing decisions), admin/metrics read paths,
  and the build boundary between the public and private repos.
  Status: brainstorm 2026-12-03 (Pass 6). Nothing here is built. Counts are from the branch at commit e5e7b4e.
-->

**Status:** brainstorm (Pass 6). Each step can merge on its own and keeps behaviour unchanged.

## 1. What the code looks like today (measured)

| Fact | Value | How it was counted |
|---|---:|---|
| Non-test Go files in `P2P-AI-Gateways/Go/internal/gateway` | 143 | `ls *.go \| grep -v _test` |
| Non-test lines in that one package | 63,276 | `wc -l` |
| Largest files | `server.go` 3,262, `federation_hub.go` 1,914, `node_attach.go` 1,828, `config.go` 1,715, `core.go` 1,513 | `wc -l` |
| Methods on `*Registry` | 65, of which 34 in `scheduler.go`, 15 in `core.go`, 10 in `reputation.go` | `grep "^func (r \*Registry)"` |
| Direct uses of the registry lock **outside** the registry (`.Reg.mu`) | **29**, in 7 files: `api_models`, `api_pull`, `metrics`, `node_attach`, `orchestration_tools`, `server`, `shared_relay` | `grep -o "\.Reg\.mu"` on non-test files |
| Direct reads of the node map outside the registry (`.Reg.Nodes`) | 13 | same |
| Files that mention federation | 30 | `grep -l federation` |
| Gateway sub-packages that already exist | `accounts`, `contextpool`, `flow`, `uploads` | `ls internal/` |

**What this means.**
* The registry is shared mutable state with **no encapsulation**. Handlers take its mutex and walk its map
  directly.
* Any change to locking, such as fixing A5 or sharding by cluster for 04, has to touch 7 files and 29 call sites,
  not one type.
* Everything the private repo needs (master, federation hub, admin UI) sits in the same Go package as what the
  public release needs. A `go build` cannot leave one half out, so today the split in 06 would be a fork, not a
  dependency.

## 2. R-1 A registry facade (no behaviour change)

**Change.**
* Make `mu` and `Nodes` unexported in practice by giving every outside reader a method:
  * `Reg.View(func(v RegistryView))` for consistent multi-field reads;
  * `Reg.NodeIDs()`;
  * `Reg.ModelsLoaded()`;
  * `Reg.MetricsSnapshot()`.
* Replace the 29 lock sites and 13 map reads with those calls. That is mechanical and reviewable file by file.
* Add a `go vet`-style check to CI, a simple grep test, that fails if `.Reg.mu` appears outside the registry's own
  files.

**Why first.** Every later step changes the registry's internals. After R-1 those changes are local.

**Security.** One place enforces the trust and visibility filters on node data. That lowers the risk that a new
handler leaks a node's address or a private node's models (CWE-200).

## 3. R-2 Copy-on-write routing snapshot (removes 09 A5)

**Idea.**
* Routing *reads* (every request) vastly outnumber routing *writes* (a heartbeat every 5 s per node by default,
  `heartbeat_interval_s` in the node's `config.go`, plus lease and release).
* So keep an immutable `routeSnapshot`, holding per-node capability, tier, loaded models, EWMA speed and queue,
  behind an `atomic.Pointer`.
* `rankLocked` becomes `rank(snapshot)`, which needs **no lock**: requests rank concurrently.

**Write side.**
* Heartbeats and leases update the mutable registry under `mu` as now. They mark it dirty.
* A single rebuilder publishes a new snapshot at most every `Δ` (proposal: 50 ms) or immediately on a lease or
  release that changes queue counts.
* Leases still need one tiny critical section: an atomic in-flight counter per node, with compare-and-swap on
  `inflight < cap`. A request that loses the race simply takes its next-ranked candidate.

**Cost model.** Let N be the nodes, h the heartbeat interval and λ the request rate.

| Quantity | Today | With the snapshot |
|---|---|---|
| Work under the global lock per request | O(N) scoring plus N `why` maps (A5) | O(1) (lease CAS) |
| Snapshot rebuilds per second | — | ≤ min(1/Δ, N/h + lease events) |
| Example: N = 1,024 (attach cap), h = 5 s, λ = 200 req/s | 200 × O(1,024) under one lock = 204,800 node-scorings/s, serialised | 205 heartbeats/s coalesced into ≤ 20 rebuilds/s × 1,024 = 20,480 node-copies/s, off the request path, while the 204,800 scorings run in parallel on all cores |

* **Staleness** is at most Δ = 50 ms. That is under half a heartbeat's jitter, and it is bounded because the lease
  CAS still sees the live in-flight count.
* `why` maps are built **only** when `explain=1` is requested (A5's own fix). The snapshot makes that cheap to keep.

**Acceptance.**
* `BenchmarkRank1024` (09 §8): p99 at least 2x lower with 8 concurrent rankers.
* The explain output is byte-identical on a fixed snapshot (a golden test).
* The race detector is clean (`go test -race`).

## 4. R-3 Package seams that follow the trust boundaries

Proposed sub-packages, moved in this order so each step compiles alone:

| Package | Takes | Public / private (06) | Depends on |
|---|---|---|---|
| `internal/registry` | `Registry`, `Node`, `routeSnapshot`, reputation | Public | — |
| `internal/sched` | ranking, scoring, tiers, clusters (04), engine routing (05: NEXUS vs Ollama) | Public | `registry` |
| `internal/attach` | `node_attach`, heartbeats, `run_inference` commands, streams | Public | `registry`, `sched` |
| `internal/api` | OpenAI-compatible endpoints (`api_*`), auth, rate limits | Public | `sched`, `attach` |
| `internal/agent` | `agent_runs*`, tools, missions | Public | `api` |
| `internal/federation` | `federation_*`, shared relay and leases | **Private-capable**: interfaces public, master-side hub private | `registry` |
| `internal/master` | `master`, admin observe/data APIs, admin UI | **Private** (the private master repository) | everything above, through interfaces |

**How the split then works.**
* The public repo builds a gateway binary with `federation/member` and **without** `master`. A build tag or a
  registration hook (`gateway.RegisterExtension(...)`) lets the private master repository import the public module as a Go
  dependency and add its extensions.
* That replaces "copy files and keep two forks in sync" with "**the private repo depends on a tagged public
  version**". The public release stays the single source of truth for the hot path that volunteers run.
* The opt-in admin access to gateways from 06 stays a *protocol* (signed admin commands with gateway consent),
  not shared code, so the public binary never contains master-only privileges.

**Effort.**
* About 63k lines move. Go's compiler checks every move, and the steps are pure moves plus exports.
* The risky part is not the moves but R-1's lock sites, which is why R-1 comes first.

## 5. R-4 The node's hot path (small, node-only)

The node is already split into eight sub-packages (`composebroker`, `egress`, `reach`, `sandbox`, `shard`,
`splitlocal`, `webrunner`, `node`). The Pass 6 audit asks for one small internal seam: a **`jobstream`** type
that owns, per job:
1. the per-job `context.WithCancel` (A9);
2. the single sender goroutine with adaptive batching (A1);
3. the result hash and count (unchanged);
4. the optional result copy only when the gateway asks for it (A6).

Today these concerns are spread over `executor.go`, `node.go` (`postEvent`) and `ollama.go` (`Stream`). One type
makes the three fixes one reviewable change, and gives NEXUS's runtime (05) the same streaming contract as Ollama
for free.

## 6. Order and guardrails

| Step | Depends on | Merge rule |
|---|---|---|
| R-4 `jobstream` (A1, A6, A9) | — | Node-only; fake-gateway test from 09 §8 |
| R-1 registry facade | — | No behaviour change; grep guard in CI |
| R-2 snapshot | R-1 | `BenchmarkRank1024` + golden explain + `-race` |
| R-3 packages | R-1 (R-2 optional) | Pure moves; one package per PR |
| 06 split by module dependency | R-3 | Public tag consumed by the private master repository |

None of this puts the gateway in the tensor hot path (ADR-001). Each step is measured before it merges, following
the repo rule.
