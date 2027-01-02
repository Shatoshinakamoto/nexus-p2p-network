# Batch 65: `pipeline3`, `fairqueue`, and `chaosplan`

## Summary

Adds three cohesive, stdlib-only Go leaf packages in `projects/nexus-p2p-network/P2P-AI-Gateways/Go`:

1. **`internal/pipeline3`** (`NEXT_TODO.md:377`, `378`, `379`, `381`):
   - `ValidatePlan` enforces 3+ pipeline stages (`head -> middle... -> tail`), contiguous non-overlapping layer ranges, unique non-gateway stage peers, sequential direct activation hops, direct `tail -> head` token return, and proves zero activation bytes traverse the gateway (`GatewayActivationBytes == 0`, control edges carry 0 payload bytes).
   - `ComputePlanDigest` / `VerifyPlanDigest` compute order-invariant, length-prefixed domain-separated SHA-256 plan digests (`P2P-AI-PIPELINE3-PLAN-V1`) verified in constant time.
   - `RescheduleMachine` models `kill_head`, `kill_middle`, `kill_tail`, `kill_gateway`, `kill_link`, and `lease_expired` transitions with monotonic clocks, strict epoch fencing against stale/replayed commits, duplicate-peer rejection on reassignment, and capped retry budgets (`MaxRetries`).
   - `EvaluateParity` computes `L1`, `MeanL1`, `LInf`, and token mismatch rates against a single-machine baseline with matching model SHA-256 and pinned model/runtime/compiler provenance (`P2P-AI-PIPELINE3-PARITY-V1`).

2. **`internal/fairqueue`** (`NEXT_TODO.md:397`, `398`):
   - `Scheduler` implements weighted Deficit Round Robin (DRR) across isolated tenants with nested round-robin across sessions within each tenant, bounded deficit credit caps, duplicate task ID rejection, tenant/session/queue/cost/payload caps, and tenant-scoped `CancelSession` / `Stats`.
   - `ValidateMigrationEnvelope` validates stage-replacement session-migration checkpoint envelopes with strict tenant/session/plan/stage/layer isolation, monotonic epoch and sequence fencing, peer revocation checks, TTL bounds, optional required inline payload bytes, and constant-time SHA-256 verification (`SealPayload`, `ComputeEnvelopeDigest` with domain `P2P-AI-FAIRQUEUE-CKPT-V1`).

3. **`internal/chaosplan`** (`NEXT_TODO.md:414`):
   - Pure deterministic dry-run policy verifier covering all six required fault categories: `packet_drop`, `packet_reorder`, `disk_full`, `memory_cap` (`FLM-05` 1 GiB `MemoryFloorBytes`), `daemon_restart`, and `credential_rotation`.
   - Fails closed on any non-dry-run mode (`ErrDryRunRequired`), missing `ZeroHostDisruption=true`, missing `CCR-1` `PreservesForeground=true`, duplicate scenario IDs, missing scenario categories, or policy findings; emits an order-invariant canonical SHA-256 report digest (`P2P-AI-CHAOSPLAN-V1`). Zero real process, disk, or network disruption.

## Security & Bounds

- Explicit `needs` / `fails` / `provide` capability contracts in every production file header.
- Go standard library only; zero `os/exec`, `math/rand`, `syscall`, `unsafe`, or plaintext HTTP literals.
- `CWE-20` / `CWE-294` / `CWE-345` / `CWE-362` / `CWE-400` / `CWE-639` controls enforced across all three packages.
- Dry-run isolation and `FLM-05` / `CCR-1` invariants checked deterministically.

## Validation

Run inside `P2P-AI-Gateways/Go`:

- `gofmt -l internal/pipeline3 internal/fairqueue internal/chaosplan`
- `go vet ./internal/pipeline3/... ./internal/fairqueue/... ./internal/chaosplan/...`
- `go test -count=1 ./internal/pipeline3/... ./internal/fairqueue/... ./internal/chaosplan/...`
