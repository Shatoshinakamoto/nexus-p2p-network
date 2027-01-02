# Architecture Overview — P2P Network GPU

> **Early design, kept for its reasoning.** The tiers, shards and settings below are not how the gateway works today.
> For the running system read [universal-architecture.md](universal-architecture.md) and [api/gateway.md](api/gateway.md).

## Executive Summary

P2P Network GPU is an open-source, secure, distributed AI inference network
with two distinct execution modes:

1. **Distributed single-model inference** (Project A): One model is partitioned
   across multiple physical GPUs using pipeline parallelism. Activations move
   directly worker-to-worker; the gateway never relays tensors.

2. **Federated/ensemble Ollama serving** (Project B): Peers run independent
   local Ollama models; the gateway routes, load-balances, and combines
   responses. More practical as an early demo, but does NOT pool VRAM.

These are separate execution modes and are labeled clearly in the API/UI.

## System Components

```
┌─────────────────────────────────────────────────────────────────────┐
│                      CLIENT (Ollama-Compatible)                     │
│  curl / ollama client / custom SDK  ──HTTP/JSON──>  Gateway:8080   │
└─────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    PROJECT B — CONTROL PLANE (Go)                    │
│                                                                       │
│  ┌─────────────┐   ┌─────────────┐   ┌─────────────┐                │
│  │ Ollama API  │   │  Scheduler  │   │   Worker    │                │
│  │   Handler   │   │  (affinity, │   │ Policy Gate │                │
│  │  /api/chat  │   │   cap,      │   │ (digest     │                │
│  │  /api/generate│ │   eviction) │   │  allowlist) │                │
│  └─────────────┘   └─────────────┘   └─────────────┘                │
│           │                    │                      │             │
│           └──────────gRPC+mTLS─┴──────────────────────┘             │
│                          Control Plane                              │
│                          (signed plans,                            │
│                           enrollment,                              │
│                           heartbeats)                              │
└─────────────────────────────────────────────────────────────────────┘
                                      │
                                      │ direct data channel
                                      ▼ (worker-to-worker, gateway bypasses)
┌─────────────────────────────────────────────────────────────────────┐
│                 PROJECT A — DATA PLANE (C++20)                       │
│                                                                       │
│  Worker A                                              Worker B      │
│  ┌──────────┐     activations     ┌──────────┐                  │
│  │ Stage 0  │ ────────────────>  │ Stage 1  │                  │
│  │ layers   │  (framed binary     │ layers   │                  │
│  │ 0..k-1   │   frames, CRC32,    │ k..L-1   │                  │
│  │          │   sequence, credits)│          │                  │
│  └──────────┘                     └──────────┘                  │
│       ▲                              ▲                            │
│       │                              │                            │
│   GGUF parser                   GGUF parser                       │
│   LlamaBackend                  LlamaBackend                      │
│   ComputeBackend                ComputeBackend                    │
└─────────────────────────────────────────────────────────────────────┘
```

## Project A — C++20 Runtime (Data Plane)

**Purpose:** Execute one model across multiple physical GPUs using pipeline
parallelism, with 3-way cluster tiers plus an optional 4th apex cluster.

### Components

| Component | File | Purpose |
|-----------|------|---------|
| Result/Status | `result.hpp` | Explicit error handling (no exceptions) |
| Bytes | `bytes.hpp` | Deterministic big-endian serialization |
| TensorDescriptor | `tensor_descriptor.hpp` | Overflow-checked tensor sizes |
| Activation | `activation.hpp` | Activation tensor wire encoding |
| Framing | `framing.hpp` | 32-byte frame header, CRC32, sequence replay guard |
| ExecutionPlan | `execution_plan.hpp` | Signed plan + worker authorization |
| Signature | `signature.hpp` | Signature verifier interface (fail-closed) |
| ExecutionSession | `execution_session.hpp` | Session state machine |
| ComputeBackend | `compute_backend.hpp` | Backend abstraction (CPU reference; planned GPU: NVIDIA CUDA, AMD ROCm/HIP, Vulkan, Metal) |
| PipelinePlanner | `pipeline_planner.hpp` | Capacity- and latency-aware layer partitioning |
| StageRunner | `stage_runner.hpp` | One pipeline stage: frame → validate → forward → frame |
| GGUF Parser | `gguf.hpp` + `gguf.cpp` | GGUF v3 model file parser |
| Llama Adapter | `llama_adapter.hpp` + `llama_adapter.cpp` | llama.cpp/GGML backend adapter |
| TCP Channel | `tcp_channel.hpp` + `tcp_channel.cpp` | Worker-to-worker data channel |
| Cluster Planner | `cluster_planner.hpp` + `cluster_planner.cpp` | 3-way tiers + apex cluster planning |
| Compression | `compression.hpp` + `compression.cpp` | zstd/lz4/toon compression layer |
| Prompt Verifier | `prompt_verifier.hpp` + `prompt_verifier.cpp` | Original prompt vs response drift check |

### Cluster-Aware Pipeline (3-Way + Apex)

Requests climb from lower clusters to higher clusters:

```
Tier 1 (Standard GPU/CPU, 8-32GB) →
Tier 2 (Aggregator, 32-64GB) →
Tier 3 (Apex Prep, 64-96GB) →
Tier 4 (Apex, ≥64-96GB configurable)
```

Each tier processes its assigned layers and passes compressed responses up.
The apex cluster produces the final thorough response. Cluster count is
configurable (1-8 clusters per request).

### Prompt Rechecking (Ladder Verification)

As responses climb from tier to tier, each tier rechecks its output against
the original prompt using a keyword overlap heuristic. Higher tiers have
stricter consistency thresholds (apex: ≥30% overlap; tier 1: ≥15%).

### Key Design Decisions

- **ADR-001:** Gateway never relays tensor/activation payloads
- **ADR-002:** Pipeline parallelism first (not tensor parallelism)
- **ADR-003:** Backend-neutral; llama.cpp/GGML initial backend
- **ADR-004:** No arbitrary remote execution
- **ADR-005:** Model identity = SHA-256 digest
- **ADR-006:** Worker independently enforces policy
- **ADR-007:** Failure recovery = abort + reschedule
- **ADR-008:** Control/data plane separation
- **ADR-009:** Linux + GPU (NVIDIA CUDA or AMD ROCm/HIP; Vulkan portable), 2 machines, 1 GPU each
- **ADR-010:** Existing native backend first

### Data Flow

```
Client request → Gateway (control plane)
     ↓
Gateway signs ExecutionPlan → Worker A + Worker B
     ↓
Worker A computes layers 0..k-1 → activation frame → Worker B
     ↓
Worker B computes layers k..L-1 → final output → Gateway
     ↓
Gateway streams response to Client
```

## Project B — Control Plane (Gateways) and Product Layer

**Purpose:** Coordinate workers, schedule jobs, expose Ollama-compatible API.

(Updated 2026-11-08. This section used to list the files of the legacy gateway in `p2p-ai-model-network/gateway`,
which never compiled and was removed; see [MASTER-TODO.md](MASTER-TODO.md) section 13.)

### Components

| Component | Where | Purpose |
|-----------|-------|---------|
| Reference gateway | `P2P-AI-Gateways/Go/internal/gateway/` (`server.go`, `core.go`, `config.go`) | Ollama-compatible and OpenAI-compatible API, API keys, rate limits, node registry, tier routing |
| Gateway entry point | `P2P-AI-Gateways/Go/cmd/gateway/main.go` | Reads `GATEWAY_*` settings and starts the server |
| Other gateway languages | removed (ADR-031) | Go is the only gateway; the TypeScript code is now `decentralized/gateway-core` |
| Plan signing | `P2P-AI-Gateways/Go/internal/gateway/plan_sign.go` | Signed execution plans for the sharded runtime |
| Metrics, logs, shared state | `metrics.go`, `logging.go`, `shared*.go` | `/metrics`, structured logs, Redis-backed limits and keys |
| Peer nodes | `P2P-AI-Nodes/<Language>/` | Compute suppliers that register with a gateway and serve models |
| Node policy | `P2P-AI-Nodes/<Language>/` (Go: `internal/node/policy.go`), checked by `P2P-AI-Nodes/spec/vectors.json` | Closed op set, trusted gateways, digest allowlist, model cap, context and load limits, contribution mode |
| Control proto | `protocol/control/proto/p2p/v1/control.proto` | Control-plane schema; compiles and passes `buf lint` and `buf breaking` ([proto-lint](commands/proto-lint.md)) |
| Web app | `P2P-AI-Web/TypeScript/` | User-facing website and admin pages |

### Gateway package seams (ADR-051 R-3, in progress 2026-12-12)

The gateway is one Go package (`internal/gateway`, 255 non-test files). R-3 splits it along trust lines. It is done
one leaf package per commit, with forwarding aliases left behind so other work keeps compiling.

| Package | Status | Holds | Allowed imports |
|---|---|---|---|
| `internal/sched` | built | until-solved-index ladder maths (`ladder_index.go`) | standard library only |
| `internal/federation` | built (leaf slice) | nested-hub limits, `hub_path` check, request chain, id pattern (`nested.go`) | standard library only |
| `internal/master` | built (leaf slice) | signed opt-in, released-profile verifier, master origin constants (`owner.go`) | standard library only |
| `internal/registry` | built (leaf slice, PRC-F-28a1) | model catalog and digest pinning (`catalog.go`), UMD block (`umd.go`), recommender (`recommend.go`); `Registry`/`Node` still in gateway (PRC-F-28a) | standard library and the leaf `licence` only |
| `internal/attach` | not built (PRC-F-28b) | `node_attach`, heartbeats, streams | `registry`, `sched` |
| `internal/api` | built (leaf slice, PRC-F-28c1) | token bucket, keyed rate limiter, auth-failure lockout, bounded-map helpers (`ratelimit.go`); endpoints and auth still in gateway (PRC-F-28c) | standard library only |
| `internal/agent` | built (leaf slice, PRC-F-28d1) | `WorkspaceTool`, tool-argument cleaning/checking, repair format, text tool-call reader, environment note, examples; run loop and missions still in gateway (PRC-F-28d) | standard library only |

**Trust-line rule** (checked by `TestImportBoundaries` in `internal/gateway/import_boundary_test.go`, which parses the
imports of every sub-package): `sched` and `registry` import nothing of the gateway; `api` and `attach` never import
`master` or `federation` (nor `agent`); `federation` never imports `api`, `attach`, `agent` or
`master`; no sub-package imports package `gateway` (that would be a cycle). The public binary therefore cannot reach
master-only code by construction (NIST AC-6, SC-3; CWE-1057).

**Why the rest is blocked.** A decl-level analysis (2026-12-12) shows that 250 of 255 files reference `Server`,
`Registry`, `Node` or `Config` (all in `core.go` / `server.go`). Only code that does not touch them can move first:
that is what the three packages above hold. The next step is to move `Node`, `Registry` and `Config` into `registry`
(exporting their unexported fields behind accessors, R-1 already removed the outside lock sites), after which `attach`,
`api` and `agent` can move without a cycle. Remaining cost is the field renames across the package, not new logic.

### Key Design Decisions

The full list is in [DECISIONS.md](DECISIONS.md) (one copy for the whole repository since 2026-11-08).

- **ADR-011:** C++ runtime and data plane first
- **ADR-012:** Two projects, languages chosen per subsystem
- **ADR-013:** Fail-closed verification until real crypto is wired
- **ADR-014:** Ollama-compatible API facade; fork only as last resort
- **ADR-015:** Compression is optional and configurable, never needed for correctness
- **ADR-016:** Request and model distribution before distributed model execution
- **ADR-017:** NodeBridge is retired from deployments; the Go gateway is the only production gateway for node attachment

### Execution Modes

| Mode | Description | Status |
|------|-------------|--------|
| `replica` | Route to single worker serving the model | Implemented |
| `map_reduce` | Shard context across workers; synthesize on apex peer | Partial: built for API clients 2026-12-26 ([long-text.md](features/long-text.md)) + bounded planner/synthesizer contract & unit tests in `P2P-AI-Gateways/Go/internal/mapred`; the website and the desktop app have no field for it yet, it has not run with a real model, and `internal/mapred` is not yet wired into the HTTP path |
| `pipeline` | Route through Project A's distributed runtime | Implemented as split models instead of a request field: the operator lists them in `GATEWAY_SHARDED_PIPELINES_FILE` and a chat request for such a model runs split ([split-sessions.md](features/split-sessions.md)) |

## Trust Profiles

| Profile | Description | Use Case |
|---------|-------------|----------|
| `private` | Peers explicitly controlled by same operator | Sensitive workloads |
| `trusted` | Operator-defined approved group | Disclosed operators, policy |
| `public` | Independently operated peers; user opts in with warning | Public compute |

How a node gets its level, how a request sets the level it needs, and the routing rule are designed in
[public-network.md](public-network.md) (2026-11-08; not built yet).

## Security Boundaries

| Boundary | Protection |
|----------|------------|
| Client → Gateway | TLS 1.3, input validation, size limits |
| Gateway → Worker | mTLS, signed plans, worker-side policy |
| Worker → Worker | Direct TCP, frame validation, credit flow control |
| Worker local | Digest allowlist, model cap, context limits |

## What Is NOT a Safe Assumption

- **Aggregate VRAM is not contiguous VRAM.** A 4 × 24 GB pool ≠ one 96 GB GPU.
- **WAN tensor parallelism is not practical** as a first target.
- **A generic GPU-call interceptor is not realistic.** Use explicit backend stage boundaries.
- **Forking Ollama is a last resort.** Start with the API facade.

## Project Scope (checked against `main`, 2026-11-08)

The v0.1.0 lists that stood here (October 2026) were out of date. What exists now, and what is still open, is tracked
item by item in [MASTER-TODO.md](MASTER-TODO.md); this is the short version.

### Included

- Gateways in Go (reference, used by the Docker stack), Python, TypeScript and Rust: Ollama- and OpenAI-compatible API,
  per-key rate limits and quotas (HTTP 429 with `Retry-After`), node registry with heartbeats, tiers. The Go gateway also
  accepts nodes directly on its node port, signs node commands with Ed25519 and can require admin approval of nodes.
- Compute-supplier nodes in Python, Go, Rust, TypeScript and C++ that verify signed commands and run them on their own
  local Ollama.
- C++20 distributed runtime: framing, activation encoding, signed execution plans verified with Ed25519 (libsodium),
  planner, session state machine, GGUF parser, mTLS transport (TLS 1.3, POSIX only) and the tail-stage worker
  `p2p_stage_worker`.
- Next.js web app with accounts, CSRF protection, RBAC and rate limits.
- Docker stacks (development, component test, peer node) and a real-Ollama Docker test for all five node languages.

### Not included yet

- Head-side driver for sharded inference across machines, and a two-machine test (MASTER-TODO section 10).
- GPU compute backends in the distributed runtime: CUDA, ROCm/HIP, Vulkan, Metal. Nodes use Ollama's own GPU support.
- mTLS in the distributed runtime on Windows; TLS in the C++ node on Windows.
- Admin GUI for the gateway, node GUI or tray app, CLI and SDKs (MASTER-TODO sections 3, 5 and 11).
- Public-network defences: trust domains, reputation, Sybil resistance (MASTER-TODO section 12).

## Non-Goals (Early Milestones)

- Arbitrary remote code execution
- Transparent Internet-wide tensor parallelism without benchmarks
- Custom GPU kernels before backend reuse is insufficient
- Centralized gateway relaying tensor data
- Treating total network VRAM as one globally addressable memory pool
