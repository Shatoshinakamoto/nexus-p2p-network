# Prior P2P Work Consolidation Audit

**Audit date:** 2026-11-04  
**Repository:** `Shatoshinakamoto/nexus-p2p-network`  
**Audited base:** `main` at tree commit `684bfb59a3bbf247354069556e75b4f2ab7f0eab`  
**Working branch:** `integration/p2p-ai-consolidation-2026-11-04`

## Purpose

Consolidate proven work from the earlier **P2P GPU Network** and **Distributed Inference Architecture** efforts into this repository without duplicating existing implementations, weakening security boundaries, or presenting simulated behavior as distributed inference.

This is an audit and migration plan. The user supplied two source archives on 2026-11-04; they have been inventoried and their standalone Go packages were tested, but their code has not yet been imported into the canonical current modules. No two-machine distributed inference run has passed.

## Repository components already present

| Existing component | Current location | Disposition |
|---|---|---|
| Go gateway/control plane | `P2P-AI-Gateways/Go/` | Keep as the primary Go gateway; extend in place. |
| Python/Rust/TypeScript gateway ports | `P2P-AI-Gateways/` | Keep as compatibility/contributor implementations; do not create competing gateways. |
| Multi-language compute nodes | `P2P-AI-Nodes/` | Keep as the node implementation family. |
| Web application | `p2p-ai-model-network/web/` | Keep as the frontend; reconcile its path with the documented `web/` convention separately. |
| C++ distributed runtime | `distributed-ai-model-network/runtime/` | Keep as the native execution/data-plane foundation. |
| Canonical Go node/worker | `P2P-AI-Nodes/Go/internal/node/` | Confirmed owner for worker lifecycle integration; already contains identity/crypto, policy, Ollama executor, model management, hardware discovery and tests. Extend this package. |
| Legacy Go worker policy | `p2p-ai-model-network/worker/` | Removed 2026-11-08 after checking: every rule is in `P2P-AI-Nodes/Go/internal/node/policy.go` and the shared policy vectors. |
| Legacy Go gateway | `p2p-ai-model-network/gateway/` | Removed 2026-11-08. It never compiled and is superseded by `P2P-AI-Gateways/Go`; do not revive it. |

Relevant existing runtime sources include the pipeline/cluster planners, stage protocol, mTLS transport, llama adapter boundary, and runtime tests under `distributed-ai-model-network/runtime/`. These are already in this repository and should be integrated with the gateway/worker path rather than copied into a second runtime tree.

## Earlier implementations to recover and integrate

The following work was implemented in the earlier Go project. The actual source archives are available in this conversation but are not committed to the current Git tree. Their Go packages were extracted and tested in isolation; these results do not validate integration with the current repository.

| Earlier implementation | Evidence/status from prior milestone | Target |
|---|---|---|
| Go MVP: protocol, gateway, worker, security, smoke tests | `go test -race ./...`, `go vet ./...`, gateway/worker builds, smoke and mTLS smoke passed in the recorded environment | Use as historical reference; retain the current gateway/node implementations as canonical. |
| Heterogeneous layer-placement planner | Deterministic planner tests passed; contiguous ranges and insufficient-memory rejection; no real distributed execution | Reconcile with existing C++ pipeline planner and any current Go planner before importing. |
| Inference context and cancellation propagation | `InferenceContext`, optional `ContextExecutor`, Ollama cancellation propagation implemented and Go race tests passed | Port the lifecycle semantics into the canonical Go worker/gateway APIs where absent. |
| Model manifest validation and duplicate-device rejection | Implemented with planner/cancellation milestone | Reuse validation rules; define one canonical manifest and conformance fixtures. |
| Shard lifecycle | Go `ShardManager` validation/reservation/prepare/commit/abort/release, rollback and idempotency tests passed | Integrate into the canonical worker package; do not expose it until authenticated RPC and persistence are wired. |
| Signed shard assignments | Ed25519 domain-separated assignment envelope; target peer/device, model digest/profile, shard range, validity, nonce and fencing checks | Integrate with the canonical worker authorization pipeline and formalize cross-language serialization. |
| Durable worker leases | Private atomic JSON journal, persistent nonce history/fencing, symlink/permission/corruption checks and fail-closed persistence behavior; Go race/vet/smoke checks passed | Integrate into worker startup before accepting assignments; retain single-process journal limitation until locking/HA is designed. |
| Durable deployment coordinator | Gateway-side deployment journal, restart fencing and reconciliation primitives | Integrate with the canonical gateway only after authenticated shard RPC exists. |
| Runtime adapter boundary | Runtime-neutral typed adapter; llama.cpp/GGML first on controlled LAN, vLLM separately for homogeneous GPU-rich clusters | Keep the adapter boundary; no generic command/process execution API. |
| Ed25519 gateway signing-key store | 2026-11-03 archive: `internal/keys/keystore.go` and tests; atomic 0600 file writes, strict JSON/key-pair validation, symlink/permission rejection, key rotation and public-key export. Standalone `go test ./...` and `go vet ./...` passed here. | Candidate package for the future shard-assignment signing identity. It is not the existing API-key KeyStore and must not replace API-key storage. |
| mTLS peer identity | 2026-11-02 archive: TLS 1.3 client/server config, verified SPIFFE URI peer identity and role checks; tests included. | Compare with current Go gateway TLS and NodeBridge authentication; adopt only after protocol and identity ownership are decided. |

Historical milestone evidence and design notes are in the project's prior artifact records, including `SIGNED_DEPLOYMENT_ASSIGNMENTS.md`, `WORKER_DURABLE_LEASES.md`, `DISTRIBUTED_LARGE_MODELS.md`, and `RUNTIME_ADAPTER_DECISION.md`. Those records describe tested library components and their limitations; they do not establish end-to-end integration.


## Newly supplied source archives (2026-11-04)

- 2026-11-02 peer-identity archive: includes Go worker code (worker and shard lifecycle), gateway deployment coordinator and persistent deployment journal, heterogeneous layer planner, protocol types/protobuf, mTLS/SPIFFE identity helpers, tests, reports and Linux-amd64 build artifacts. The source tree is under the archive's projects/P2P-AI-Gateways/Go path.
- 2026-11-03 gateway key-store archive: includes internal/keys/keystore.go, keystore_test.go, design notes and a Linux-amd64 static library. The Go package passed go test ./... and go vet ./... when extracted in this session.
- The 2026-11-02 archived Go project passed go test ./... and go vet ./... when extracted in this session. The race-test attempt was interrupted by the execution time limit; it is not counted as a pass.
- Do not import the prebuilt Linux-amd64 binaries or static library as source. Rebuild from reviewed source for the target platform.
- These archived packages use the older module path and gateway/worker interfaces. Import the source selectively into P2P-AI-Nodes/Go and P2P-AI-Gateways/Go only after API adaptation, test migration and protocol-version review. In particular, the archived Ed25519 signing-key store serves assignment signatures; it is distinct from the current gateway API-key hash store and the NodeBridge peer identity.

## Recommended consolidation order

### 1. Establish canonical ownership

- Gateway/control plane: `P2P-AI-Gateways/Go/`.
- Compute node and worker policy: `P2P-AI-Nodes/Go/` (confirm exact package layout before moving code).
- Native inference and stage execution: `distributed-ai-model-network/runtime/`.
- Shared protocol: the versioned protocol source already maintained by the repository; generate language bindings from one authoritative schema.
- Frontend: the existing Next.js application.

Do not keep two active Go gateways or two independent worker implementations with divergent protocol/security rules.

### 2. Recover and import Go worker lifecycle code

Extend `P2P-AI-Nodes/Go/internal/node/` with the earlier shard lifecycle, signed assignment verifier, durable lease store, and tests. The current node already has an `Executor` with a cancellation flag, but the inspected implementation does not yet expose the earlier `InferenceContext` / `ContextExecutor` propagation contract. Replace polling-only cancellation with context-driven cancellation through the Ollama/runtime adapter without breaking the current job protocol. Preserve typed operations only. The worker must independently enforce:

- mTLS peer identity and gateway identity binding;
- signed, expiring assignment and strict target peer/device binding;
- immutable model digest/profile and contiguous layer range;
- replay/nonce/fencing protection, durable before acknowledgement;
- local model allowlist, resource limits, device ownership and memory budget;
- idempotent prepare/commit/abort/release and bounded cleanup;
- context cancellation and session expiry.

Do not trust gateway scheduling decisions as authorization. Do not add shell, arbitrary process, plugin, or arbitrary filesystem operations.

### 3. Reconcile planning and execution

Use one model manifest and one placement contract across Go and C++. The planner must distinguish CPU RAM from GPU VRAM, account for per-stage overhead/KV cache, require backend compatibility and network suitability, and produce ordered contiguous stages. A plan is not proof that a runtime can execute it.

The gateway coordinates control messages only. Workers exchange activation/tensor payloads directly over the authenticated data plane; the gateway must not relay tensor payloads in the normal execution path.

### 4. Connect the live inference path

Only after the worker lifecycle and authenticated transport are wired:

1. Gateway creates and signs a deployment plan.
2. Workers validate and durably accept assignments.
3. All stages prepare; any failure aborts every attempted stage.
4. All stages commit; partial commit failure triggers compensating release/abort.
5. Runtime starts a session and streams tokens.
6. Cancellation, timeout, peer loss and cleanup propagate across every stage.
7. The Ollama-compatible API exposes distributed mode only when the runtime confirms that the requested model/backend/topology is actually executable.

### 5. Conformance and validation

- Keep the existing test suites; add the recovered tests to the canonical module.
- Add shared golden fixtures for manifest digest, assignment signatures, execution plans, protocol frames and error cases.
- Run Go unit/race/vet/build, C++ CMake/CTest, web typecheck/lint/unit/e2e, security scanners and the existing cross-language E2E matrix.
- Add a real two-host test on a controlled LAN: immutable model digest, stage loading, worker-to-worker activation transfer, token generation, cancellation, worker failure and resource cleanup.
- Record exact commands, environment, hardware, model revision, logs and test results. Never upgrade a mocked/simulated test result to a real distributed-execution claim.

## Security review item

The audited Git tree contains a root-level `.env` entry. Its contents were intentionally not retrieved. Verify locally whether it contains only non-secret development defaults. If it contains credentials, remove it from version control, rotate the exposed credentials, and retain only a sanitized `.env.example`. A `.gitignore` rule alone does not remove an already tracked secret.

## Known limitations that must remain visible

- The C++ two-stage smoke/runtime tests do not by themselves prove the gateway's live inference endpoint invokes the distributed runtime.
- The Go shard lifecycle and durable lease work were tested as library components in earlier milestones; the old milestone explicitly did not yet wire worker startup, signed-assignment RPC, gateway key provisioning/rotation, or a concrete authenticated shard transport.
- The durable file journal is single-process and does not protect against a privileged local root attacker rewriting the journal and its directory.
- Multi-machine real-model execution, broad WAN suitability, and general tensor parallelism must not be claimed until measured end-to-end.
- Existing repository status documents report historical environment-specific test results. Re-run the current branch's suites before claiming current validation.

## Immediate next implementation slice

Recover the exact prior Go source artifact for the shard lifecycle + signed assignments + durable leases, compare it against the confirmed canonical package `P2P-AI-Nodes/Go/internal/node/`, then port only missing code and tests. In the same slice, integrate `InferenceContext` / `ContextExecutor` cancellation semantics into the existing Go executor and backend adapter. Follow with the Go gateway deployment coordinator integration and a worker-to-worker C++ runtime bridge.

This audit intentionally avoids copying old gateway implementations wholesale: the current repository already has a more complete gateway and cross-language node family.
