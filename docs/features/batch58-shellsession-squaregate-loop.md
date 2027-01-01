# Batch 58: `shellsession`, `squaregate`, and `loopguard`

## Summary

Adds three cohesive Go leaf packages in `projects/nexus-p2p-network/P2P-AI-Gateways/Go`:

1. **`internal/shellsession`** (`CCR-6`):
   - Sandboxed, bounded `Start` / `Read` / `Write` / `Stop` / `ReapIdle` / `List` process session manager.
   - Argv-only execution (rejects shell binaries such as `sh`, `bash`, `cmd`, `powershell`, `pwsh`).
   - Fixed-capacity output ring buffer (`MaxOutputBytes`) tracking `TotalBytes` and `DroppedBytes`.
   - Enforces `MaxSessions`, `IdleTimeout`, and strict `TenantID` isolation.

2. **`internal/squaregate`**:
   - 4-Corner admission evaluator (`Speed`, `Accuracy`, `Usage`, `HardwareFloor`) with `ValidateThresholds` and `Evaluate`.

3. **`internal/loopguard`** (`P2P-NEXT-LOOP-02`, `P2P-NEXT-NET-03`):
   - `BudgetGuard`: bounded Ralph-Loop iteration, wall-time, and consecutive-no-progress guard.
   - `SummarizeTransportLadder`: orders transport probes by priority and selects the highest-priority healthy transport.

## Validation

- `gofmt -l internal/shellsession internal/squaregate internal/loopguard`
- `go vet ./internal/shellsession/... ./internal/squaregate/... ./internal/loopguard/...`
- `go test ./internal/shellsession/... ./internal/squaregate/... ./internal/loopguard/...`
- `python scripts/setup_bundle.py check`
