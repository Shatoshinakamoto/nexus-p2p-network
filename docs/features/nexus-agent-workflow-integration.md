# Nexus Agent Workflow Integration — P2P Network

**Status:** integration plan, not implemented merely by documenting it. NEXUS Engine owns the shared job/task contract and policy schema; this repository owns worker-side enforcement and transport.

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

## Ordered implementation

1. Audit the existing NEXUS network runtime plan and ADRs against the [shared NEXUS workflow contract](https://github.com/Shatoshinakamoto/nexus-engine/blob/main/docs/research/cross-project-agent-workflows-and-world-models.md).
2. Map existing NODE-SPEC messages/routes to job, task, lease, event, artifact, and verification schemas.
3. Add negative tests for wrong tenant, expired lease, stale attempt, invalid capability, oversized artifact, path traversal, replay, and cancellation.
4. Implement only missing adapter fields/routes; do not duplicate NEXUS scheduler/policy authority.
5. Run Go unit/race tests and Docker gateway→node→Ollama relay tests; record environment and run IDs. Mocks do not prove multi-host/GPU execution.

## Acceptance

Workers reject tasks disallowed by local policy; duplicate delivery cannot duplicate protected writes; expired leases/stale attempts fail; malicious artifacts cannot escape workspace or exhaust resources; progress/cancellation are observable end-to-end; existing Go suites remain green.
