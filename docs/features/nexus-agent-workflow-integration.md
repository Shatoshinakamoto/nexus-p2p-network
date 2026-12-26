# Nexus Agent Workflow Integration — P2P Network

**Status:** partial implementation (2026-12-26). A strict Go contract decoder and structural/semantic validators now live in the shared public package `P2P-AI-Nodes/Go/workflowcontract`; the gateway's `internal/nexusworkflow` package delegates to that implementation. Since 2026-12-24 the gateway's `/v1/workflows/dispatch` and the Go node's `run_workflow_task` use it; both are off by default (`GATEWAY_WORKFLOW_DISPATCH`, `workflow_worker.enabled`). NEXUS Engine owns the shared job/task contract and policy schema; this repository owns worker-side enforcement and transport.

## Goal

Dispatch bounded NEXUS workflow tasks to authenticated P2P workers without turning the gateway into an unrestricted remote-shell service.

## Mapping

| NEXUS concept | P2P responsibility |
|---|---|
| Job/task | Validate schema, tenant, scope, capabilities |
| Worker lease | Issue/renew/expire authenticated lease; reject stale attempts |
| Capability grant | Enforce locally; never trust model-supplied permissions |
| Artifact reference | Bounded content-addressed transfer with integrity checks |
| Event | Report accepted, started, progress, completed, failed, cancelled |
| Verification | Return structured results; NEXUS remains final acceptance authority |
| Budget | Enforce CPU/GPU/RAM/time/network/token ceilings locally |

## Security invariants

- Go gateway remains the sole active gateway and Go node the sole active volunteer node under current ADRs.
- Reuse the existing signed identity/mTLS design; do not create a parallel trust system.
- Workers independently validate task scope, capabilities, resource ceilings, artifact size/type, and expiry.
- No arbitrary remote shell, model-supplied executable path, or implicit host filesystem access.
- Writes/destructive actions require task-scoped authorization and idempotency keys.
- Logs redact secrets. Egress is denied unless node-local policy grants it.
- Gateway and model cannot override worker hard-deny policy.

## Latency and reliability

Reuse persistent authenticated channels; stream coarse progress and batch telemetry. Use bounded artifact chunks, checksums, resumable transfer, deadlines, heartbeat jitter, and bounded retries. Never blindly retry non-idempotent work. Schedule using queue depth, VRAM/RAM, backend, throughput, temperature, and network metrics. Cancellation prevents new steps but cannot undo completed external effects.

## Implementation snapshot — 2026-12-23

- **Added:** `P2P-AI-Nodes/Go/workflowcontract/contract.go` is the single shared Go implementation for strict typed job, task, budget, artifact, event, worker-lease, approval and verification envelopes. `P2P-AI-Gateways/Go/internal/nexusworkflow` is now a compatibility facade that imports this package; the gateway and node no longer need separate validator implementations.
- **Added:** shared positive and negative JSON fixtures are mirrored from `nexus-engine/registry/examples/workflow-v1` into the Go package testdata. Rust and Go tests consume the same cases for duplicate keys, unknown fields, nulls, invalid timestamps/digests and cyclic DAGs.
- **Added:** semantic checks for identifier/digest formats, bounded budgets, unique task IDs/capabilities/dependencies, missing dependencies, DAG cycles, RFC3339 timestamps, lease expiry ordering, event sequences and verification states.
- **Added:** standard-library Go tests in `P2P-AI-Nodes/Go/workflowcontract/contract_test.go` for the shared fixture corpus, duplicate keys at every nesting level, escaped-key aliases, bounds and semantic validation; the gateway facade has a smoke test proving it delegates to the same package.
- **Pending verification:** CI has been triggered for the decoder hardening; no passing run is claimed until the current main-branch run completes.
- **Not yet proven:** no local test run has been completed in this environment; GitHub CI for the latest shared-package commit is pending. Agent runs do not use it.
- **Existing baseline:** the gateway already has owner-scoped durable agent-run records and bounded append-only SSE event logs (`internal/gateway/agent_runs.go`); these are useful lifecycle primitives but are not the same as the NEXUS task DAG or authenticated per-task worker lease.

## Ordered implementation

1. [x] Audit the existing Go agent-run store, event stream and network runtime plan against the [shared NEXUS workflow contract](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/research/cross-project-agent-workflows-and-world-models.md); finish the NODE-SPEC/ADR field-by-field audit.
2. [x] Add strict Go contract types and semantic validation; wire `workflowcontract.DecodeStrict`, `ValidateLease`, `ValidateWorkflowLease`, and `SealWorkflowReceipt` into the live gateway `/v1/workflows/dispatch` routes (`P2P-AI-Gateways/Go/internal/gateway/workflow_dispatch.go`) and Go node `run_workflow_task` / `cancel_workflow_task` handlers (`P2P-AI-Nodes/Go/internal/node/workflow_task.go`, opt-in via `GATEWAY_WORKFLOW_DISPATCH=on` & `workflow_worker.enabled`).
3. [x] Add contract negative tests at both dispatch and worker boundaries: wrong-tenant binding, wrong worker identity, expired lease, disallowed capability escalation, arbitrary shell refusal, egress refusal, duplicate JSON keys, oversized artifact, path traversal, lease replay, tampered receipt SHA-256 digest, and cancellation (`workflow_dispatch_test.go`, `workflow_task_test.go`).
4. [x] Implement only missing adapter fields/routes; do not duplicate NEXUS scheduler/policy authority.
5. [~] Run Go unit/race tests on CI/Linux and Docker gateway→node→Ollama relay tests (`go test -v ./internal/node/... -run TestWorkflowWorker` and `go test -v ./internal/gateway/... -run TestWorkflowDispatch` verified locally on Windows; Docker relay and CI race suite run on push). Mocks do not prove multi-host/GPU execution.

## What a step may do (since 2026-12-26)

- **At the gateway** the key's lowest trust level, model list and licence rule hold. `model` and `prompt` come together or not at
  all (400 otherwise). The output tokens count in `/v1/usage` and toward the monthly caps.
- **At the node** a step with a model passes the checks of an ordinary run: the owner's mode, `allowed_models`, loaded models and
  load limits, and it holds one of `max_concurrent_jobs`. The model must be loaded already; a step never loads one.
  `workflow_worker.allowed_models` can only narrow that further.
- An answer longer than `max_artifact_bytes` fails with `resource_exhausted`; a cut answer is never sealed as complete.
- `tokens_used` is the engine's own count when it gives one within the budget, else the number of pieces.
- **Double JSON fields** are refused by the gateway, which reads the caller's text. The node gets a signed command that is already
  decoded, so a double field cannot be seen there; it refuses unknown fields and nulls.

## Acceptance

Workers reject tasks disallowed by local policy; duplicate delivery cannot duplicate protected writes; expired leases/stale attempts fail; malicious artifacts cannot escape workspace or exhaust resources; progress/cancellation are observable end-to-end; existing Go suites remain green.


## Specialist model and world-model worker support

The gateway/node contract should also support specialist inference workers for connectome-inspired language/graph models and JEPA/world models, without changing the existing trust boundary.

- Advertise model/profile digest, architecture family, modality, precision, backend, memory requirements, maximum input dimensions/frame count, supported operation (embedding, latent prediction, classification, action-candidate scoring), and local/offline capability.
- Treat latent predictions and candidate actions as untrusted artifacts. A worker may return a typed prediction result; it may not issue device commands or change a job's permissions.
- Keep whole-model inference as the v1 scheduling unit. Do not split model tensors, KV state, or predictor state across peers.
- For training, distribute signed experiment manifests and keep raw video, sensor, robot trajectory and connectome data local by default. Return only bounded, digest-bound update artifacts and evaluation records under an explicit sharing policy.
- Verify base-model digest, update schema/tensor shapes, finite values, resource budget, signer identity, replay/duplicate submission and held-out evaluation before accepting any update. Aggregation is a separate promotion decision, never an implicit worker action.
- Node-local policy must bound frame decode size/count, input/output bytes, runtime, memory/VRAM and egress. Remote code execution is prohibited.

This is an integration requirement only; no JEPA or connectome model is currently loaded or executed by the Go gateway/node.
