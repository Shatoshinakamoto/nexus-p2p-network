# Stage Checkpoints & Pool Payout Receipts (`NEXT_TODO.md:397`, `NSR-25`, `PRC-F-28d`)

## Status

- **`internal/stageckpt/checkpoint.go`** (`NEXT_TODO.md:397`): checkpoint/restart envelope validator, SHA-256 snapshot verification, and epoch/sequence-fenced stage migration gate.
- **`internal/pooltier/receipts.go`** (`NSR-25`, `P2P-NEXT-PAY-01` alignment): canonical sorted per-member pool payout receipt builder and verifier enforcing exact micro-USD sum conservation and deterministic SHA-256 digest binding.
- **`internal/federation/hub_entries.go`** (`PRC-F-28d`): pure leaf extraction of `PlanHubEntries` effective-trust computation from `internal/gateway/federation_hub.go`.

## Security Controls

- **Anti-stale writes (`CWE-362`, `NIST SC-8`)**: stage migrations require strictly advancing epoch (or same epoch + higher sequence) and matching contiguous layer range.
- **Integrity & conservation (`CWE-345`, `CWE-682`)**: checkpoints verify byte count + 64-hex SHA-256; pool receipts verify overflow-safe exact sum conservation and reject duplicate peer IDs.
- **Effective trust (`NIST AC-4`, `CWE-200`)**: `PlanHubEntries` never assigns `private` entries to federation members and fails closed on exhausted quota, unreadable usage, zero slots, or excess nesting depth.

## Wiring Status

`stageckpt` and `pooltier/receipts` are standalone tested libraries ready for runtime/settlement wiring without changing default gateway behavior. `federation_hub.go` delegates directly to `federation.PlanHubEntries`.
