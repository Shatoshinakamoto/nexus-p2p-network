# Batch 66: `benchdelta`, `gitcommitguard`, and `clusterfleet`

## Summary

Adds three cohesive, stdlib-only Go leaf packages in `projects/nexus-p2p-network/P2P-AI-Gateways/Go`:

1. **`internal/benchdelta`** (`NEXT_TODO.md:382`, `NEXT_TODO.md:392`):
   - `ValidateReport` checks strict ASCII IDs, lowercase 64-hex SHA-256 model and raw-artifact digests, bounded run/limitation/batch/network fields, quantization/dtype/compression/KV-strategy config tuples, and refuses any `ClaimsWANViability=true` report lacking measured RTT/jitter/loss/bandwidth samples (`ErrMissingWANMeasurements`).
   - `AverageSinglePhase` and `ComparePhaseSlice` strictly refuse mixed `cold` and `warm` averages (`ErrMixedPhase`), and `CompareReport` requires a same-phase baseline whenever both phases are present (`ErrPhaseMismatch`).
   - `EvaluateSquareGate` and `CompareReport` emit honest 4-Corner Square Gate verdicts (`speed`, `accuracy`, `usage`, `hardware_floor`) and an order-invariant canonical SHA-256 digest (`P2P-AI-BENCHDELTA-V1`).

2. **`internal/gitcommitguard`** (`docs/features/git-commit-tool.md:146`):
   - `ValidatePath` blocks `CWE-22` path traversal, absolute/home/drive-letter paths, backslashes, `.git` segments, leading `-` flags, and non-canonical paths.
   - `ValidateAuthorAndDCO` verifies author identity and canonical `Signed-off-by: Name <email>` DCO trailers (with optional exact author matching).
   - `ValidateAndPlan` enforces file-count, per-file byte (1 MiB default), total diff-byte, binary, duplicate case-folded path, and forbidden secret/binary extension/basename limits, returning a deterministic argv-only `git` invocation plan (with `--` option terminator and zero shell execution) sealed with `P2P-AI-GITCOMMITGUARD-V1`.

3. **`internal/clusterfleet`** (`PRC-B-15`, `PRC-C-02`, `docs/MASTER-TODO.md:184`):
   - `ValidatePolicy` refuses sub-64 GB apex VRAM thresholds (`ErrSubThresholdApex`, matching gateway `APEX_MIN_VRAM_GB` floor `64 GB`).
   - `EvaluateFleet` classifies every node strictly on its own physical `VRAMTotalGB` (never summing VRAM across peers), rejects sub-threshold apex claims into `RejectedApexIDs`, tracks `healthy`, `degraded`, `drained`, `quarantined`, and `stale` counts, evaluates health quorum and degraded ratio, and ranks eligible candidates deterministically with an order-invariant SHA-256 digest (`P2P-AI-CLUSTERFLEET-V1`).
   - `AdmitPlacement` fails closed with `ErrQuorumNotMet` unless quorum is satisfied and a deterministic member is selected.

## Security & Bounds

- Explicit `needs` / `fails` / `provide` capability contracts in every production file header.
- Go standard library only; zero `os/exec`, `math/rand`, `syscall`, `unsafe`, or plaintext HTTP literals.
- Canonical SHA-256 hashing uses netstring length framing with zero narrowing integer casts (`gosec G115` clean).
- `CWE-20` / `CWE-22` / `CWE-88` / `CWE-400` bounds enforced across all three packages.

## Validation

Run inside `P2P-AI-Gateways/Go`:

- `gofmt -l internal/benchdelta internal/gitcommitguard internal/clusterfleet`
- `go vet ./internal/benchdelta/... ./internal/gitcommitguard/... ./internal/clusterfleet/...`
- `go test -count=1 ./internal/benchdelta/... ./internal/gitcommitguard/... ./internal/clusterfleet/...`
