# Dual-engine memory ledger and slot split (NR-7)

Status: **built 2026-12-07** (restructure item NR-7, design brainstorm/04 NX-3). Go node and Go gateway only.

## 1. Overview

A volunteer can run Ollama and the native NEXUS runtime ([nexus-native-lane.md](nexus-native-lane.md), NR-8) on one
machine. Both use the same memory, so the network must never assume two full budgets. NR-7 gives such a node:

* **one memory ledger, two engines.** The gateway already keeps one resident ledger per device; each resident now
  counts against its engine (`nexus-native` for a `nexus/` model, `ollama` for everything else). A NEXUS **proxy** fronts
  Ollama's residents, so its requests add no memory.
* **a slot split.** The node chooses how many requests each engine runs at once, under one memory budget, and tells
  the gateway (`slots` on its `ollama` and `nexus-native` lanes). Both sides enforce it.

## 2. How it works

Node (`P2P-AI-Nodes/Go/internal/node/slot_split.go`), while the native lane serves at least one model and Ollama has
at least one loaded:

```
maximise  v_nexus · s_nexus · T(s_nexus) + v_ollama · s_ollama · T(s_ollama)
s.t.      kv_nexus · ctx · s_nexus + kv_ollama · ctx · s_ollama ≤ free memory
          s_nexus + s_ollama ≤ max_concurrent_jobs,   s ≤ ADR-039 class caps (big 10/5, medium 20/10, small 40/20)
T(s) = 1 / (1 + 0.15 · (s − 1))
```

* Solved by enumerating every pair (at most 41 × 41, microseconds).
* `v` is the network's demand share per engine from the gateway (`engine_demand` in the heartbeat answer), 0.5 / 0.5
  until one arrives, with a floor of 0.05. Each engine with a model keeps at least one slot when memory allows, so a
  quiet engine is not starved out of the demand count.
* Free memory is `slot_split.memory_gb`, or live free RAM plus cuda/rocm VRAM (with the context memory of running jobs
  added back). Unknown memory means no split.
* The split is recomputed on every engine recheck (60 s) and when the gateway's demand share moves by 0.05 or more;
  a changed split re-sends capabilities.
* `run_inference` over an engine's slots is refused at once as `resource_exhausted` (busy), before the job is queued.

Gateway (`P2P-AI-Gateways/Go/internal/gateway/engine_ledger.go`):

* counts in-flight requests per node per engine bucket; a node at its engine's `slots` is excluded for that engine,
  so a request is placed on a node with a free slot. When that leaves **no** eligible node (every replica's engine
  bucket is full), the caller gets a retryable **503 `no_capacity`** with a `Retry-After` header at once — the
  request is not held open. The bounded `failover_wait` (2 s, `failover_wait.go`) is a different path: it applies
  only after a node *fault* part-way through an attempt, giving an already-full *alternate* node a short moment to
  free a slot before the request gives up with the same retryable 503. A single node that is merely over its slots,
  with no alternate and no fault, is refused immediately (verified: `node.json` `max_concurrent_jobs` 2, one node,
  over-slot → 503 `no_capacity`, no server-side wait);
* keeps decayed counts (half-life 10 min) of placed requests per engine and answers native-lane nodes' heartbeats with
  `engine_demand: {"ollama": x, "nexus": 1 − x}` (rounded, only after some traffic);
* `GET /v1/status` shows `engine_ledger` per dual-engine node: `slots`, `inflight` and resident `gb` per engine.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A node over-promises memory and runs out mid-answer | One budget for both engines; `max_concurrent_jobs` stays the hard cap; the split only lowers what is accepted | CWE-400, CWE-770, NIST SC-5 |
| A false slot claim pulls more work to a node | Slots are bounded 1-256 by the lane parser and only narrow routing; the gateway's own caps still apply | NIST AC-6, CWE-20 |
| Hostile `engine_demand` values | Only a number in [0, 1] is used; anything else is ignored | CWE-20 |
| Demand record leaks request data | Two rounded shares, no names, models or keys | CWE-200 |
| Counter underflow on double release | Counts never go below 0; a lease releases once | CWE-191 |
| Unbounded search or config | Enumeration bounded to 41 × 41; `slot_split` values range-checked at start | CWE-400, CWE-1287 |

Writing code to these controls is not a formal compliance assessment.

## 4. How to use it

Nothing to turn on: a node with the native lane and an Ollama model splits automatically. To tune it, add to
`node.json`:

```json
{
  "slot_split": {
    "memory_gb": 20,
    "kv_bytes_per_token": {"ollama": 131072, "nexus_native": 16384},
    "context_tokens": 8192
  }
}
```

| Key | Type | Default | Allowed | Description and security impact |
|---|---|---|---|---|
| `slot_split.memory_gb` | number | 0 (measure) | 0-65536 | Memory both engines share for context. Set it below the real free memory to keep headroom. |
| `slot_split.kv_bytes_per_token` | object | 131072 each | keys `ollama`, `nexus_native`; 1024-16777216 | KV cache per context token per slot. Hybrid (Mamba) NEXUS models need far less (about 16 KiB). |
| `slot_split.context_tokens` | integer | 0 (= `max_context_tokens`) | 0-1048576 | Context each slot is sized for. |

Check the split in the node's capabilities (`engines[].slots`) and in the gateway's `GET /v1/status`
(`engine_ledger`). Changes take effect on node restart.

## 5. Dependencies

None added (standard library only). Checked 2026-12-07.

## 6. Limitations and known risks

* `T(s)` with β = 0.15, the 0.05 demand floor and the 128 KiB default are starting points; tune them on the PC with a
  real dual-engine volunteer (served tokens per hour against fixed caps, brainstorm/04 test 2).
* The runtime reports no live per-model resident memory yet, so the node sizes each native resident by its
  container's byte size (the quantised weights), sent as `vram_bytes` in the capabilities `loaded` list; the gateway
  adds its KV-cache estimate on top. This replaced a flat 4 GB fallback that sized a 1.9 GB container at 4 GB
  (NR-8). It is still an estimate — the container bytes, not measured VRAM — until the runtime reports its own
  resident memory (`TODO(NR-8)` in `native_lane.go`). The node treats RAM and VRAM as one pool; a runtime on CPU
  next to Ollama on GPU gets a looser split than needed (still capped by `max_concurrent_jobs`).
* Demand shares are per gateway replica and network-wide, not per model.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| No `slots` on the lanes | Not dual-engine right now (no native model served, or nothing loaded in Ollama), or memory unknown |
| Split stays **1/1** though memory is free | `max_concurrent_jobs` (default **2**) caps the two engines together, and each engine with a model keeps at least one slot — so at 2 the only split is 1 + 1. Raise `max_concurrent_jobs` in `node.json` (e.g. to 4) to let the busier engine take more than one slot; the per-class caps and the memory budget still bound it. |
| Native jobs refused as busy | The NEXUS share of the split is full; raise `slot_split.memory_gb` or lower `kv_bytes_per_token.nexus_native` for hybrid models |
| Caller gets 503 `no_capacity` under load | Every replica's engine bucket is full; this is the intended retryable refusal (honour `Retry-After`). Add capacity or raise `max_concurrent_jobs`/`slot_split.memory_gb`. It is not a hang — see §2 on the failover wait. |
| Start error `slot_split.kv_bytes_per_token keys are ollama and nexus_native` | Typo in the key |

## 8. Test evidence

* `HistoryTest/runs/2026-12-07_090852Z_gateway_9fc70df`: full Go gateway suite (incl. `engine_ledger_test.go`), pass.
* `HistoryTest/runs/2026-12-07_091125Z_node-go_9fc70df`: full Go node suite (incl. `slot_split_test.go`), pass.
* PC run with real Ollama + nexus-runtime on one GPU: still to do (full PC run later).
