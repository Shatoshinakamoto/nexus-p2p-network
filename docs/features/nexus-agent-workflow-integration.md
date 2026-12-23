# Nexus Agent Workflow Integration — P2P Network

**Status:** partial implementation (2026-12-23). A strict Go contract decoder and structural/semantic validators now exist in `P2P-AI-Gateways/Go/internal/nexusworkflow`; they are not yet wired into dispatch, leases, or worker execution. NEXUS Engine owns the shared job/task contract and policy schema; this repository owns worker-side enforcement and transport.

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

- **Added:** `P2P-AI-Gateways/Go/internal/nexusworkflow/contract.go` defines strict typed envelopes for jobs, tasks, budgets, artifacts, events, worker leases, approvals and verification results. Unknown JSON fields, trailing values, duplicate object keys (including escaped aliases), and excessive nesting are rejected.
- **Added:** semantic checks for identifier/digest formats, bounded budgets, unique task IDs/capabilities/dependencies, missing dependencies, DAG cycles, RFC3339 timestamps, lease expiry ordering, event sequences and verification states.
- **Added:** standard-library Go tests in `contract_test.go` and `contract_duplicate_keys_test.go` for valid envelopes, hostile/malformed inputs, duplicate keys at every nesting level, and escaped-key aliases.
- **Pending verification:** CI has been triggered for the decoder hardening; no passing run is claimed until the current main-branch run completes.
- **Not yet proven:** no local or archived test run has been completed for this new package. The package is not yet called by the gateway's agent-run dispatch path or the Go node executor. No new remote execution capability is enabled.
- **Existing baseline:** the gateway already has owner-scoped durable agent-run records and bounded append-only SSE event logs (`internal/gateway/agent_runs.go`); these are useful lifecycle primitives but are not the same as the NEXUS task DAG or authenticated per-task worker lease.

## Ordered implementation

1. [~] Audit the existing Go agent-run store, event stream and network runtime plan against the [shared NEXUS workflow contract](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/research/cross-project-agent-workflows-and-world-models.md); finish the NODE-SPEC/ADR field-by-field audit.
2. [~] Add strict Go contract types and semantic validation; map them to existing NODE-SPEC messages/routes and wire them into the gateway/node boundary.
3. [~] Add contract negative tests. Still required: wrong-tenant binding, expired lease/stale attempt, invalid capability at the worker, oversized artifact, path traversal, replay and cancellation tests at the real dispatch boundary.
4. [ ] Implement only missing adapter fields/routes; do not duplicate NEXUS scheduler/policy authority.
5. [ ] Run Go unit/race tests and Docker gateway→node→Ollama relay tests; record environment and run IDs. Mocks do not prove multi-host/GPU execution.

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
