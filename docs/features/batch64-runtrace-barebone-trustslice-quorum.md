# Batch 64: `runtrace`, `barebone`, `trustslice`, and `quorumsync`

## Summary

Adds four cohesive, stdlib-only Go leaf packages in `projects/nexus-p2p-network/P2P-AI-Gateways/Go`:

1. **`internal/runtrace`** (`D25/D26`):
   - Canonical single `run_id` trace envelope linking `chat -> plan -> build -> swarm` transitions with monotonic nanosecond timestamps (`TimestampNS`, `EndNS`), forward transition enforcement (optional `AllowStageSkip`), self-parent and mutual ancestor cycle rejection (`ValidateEnvelope`), and bounded span/attribute buffers (`MaxSpans`, `MaxAttrs`).
   - Deep-copied immutable snapshots with domain-separated length-prefixed SHA-256 digests (`P2P-AI-RUNTRACE-V1`) invariant to map iteration order and verified in constant time.

2. **`internal/barebone`** (`NR-12`; `docs/brainstorm/13-barebone-sandboxed-node.md`):
   - Light desktop barebone runner and Codex sandbox C2/C4 contract validator (`ValidateRequest`, `DecodeAndValidateRequest` with `DisallowUnknownFields` and trailing-token rejection).
   - Enforces `net.none`, HTTPS-only pinned installer SHA-256 (constant-time compare), CPU/RAM/disk/wall/output ceilings, absolute paths without `..`/UNC/device prefixes, BatBadBut shell-wrapper rejection, code-loading env var blocking, `codex-restricted` refusal for `model` origin, and explicit opt-in loopback-only outer-sandbox Playwright checks.
   - Provides `CheckBackendEligibility` for `desktop-c2` and `tandemforge-c4` helper probes without echoing untrusted input (`CWE-209` / `CWE-532`).

3. **`internal/trustslice`** (`PRC-F-28a..d` / `ADR-051`):
   - Read-only trust-boundary snapshot accessors across `registry`, `attach`, `api`, `agent`, `federation`, and `master` matching `P2P-AI-Gateways/Go/internal/gateway/import_boundary_test.go`.
   - Enforces deny-by-default cross-domain calls (`CheckCall`, `Authorize`), read-only action gating (`ActionRead`), forced `ReadOnly=true`, and defensive deep copies on both construction and reads via `Snapshot` and typed `Bundle` accessors.

4. **`internal/quorumsync`** (`NR-11`; `docs/features/sync-fabric.md`):
   - HLC timestamp validation, strict total ordering (`WallMS`, `Counter`, `NodeID`), overflow-safe `AdvanceHLC`, and drift-bounded `ObserveHLC`.
   - Deterministic LWW register merge (`Deleted=true` then lexicographic `Value` tie-break) with `VerifyLWWDeterminism`.
   - Add-wins OR-Set merge with commutativity, idempotence, and unseen-remove survival reporting (`VerifyORSetAddWins`).
   - 256-bucket domain-separated SHA-256 Merkle digest builder, constant-time root verifier, and bucket delta diff (`BuildMerkleDigest`, `VerifyMerkleRoot`, `DiffMerkleDigests`).

## Security & Bounds

- Explicit `needs` / `fails` / `provide` capability contracts in every production file header.
- Go standard library only; zero `os/exec`, `math/rand`, `syscall`, `unsafe`, or plaintext HTTP literals.
- `CWE-20` / `CWE-22` / `CWE-73` / `CWE-78` / `CWE-117` / `CWE-190` / `CWE-209` / `CWE-354` / `CWE-400` / `CWE-494` / `CWE-532` / `CWE-770` / `CWE-1057` controls enforced across all four packages.

## Validation

- `gofmt -l internal/runtrace internal/barebone internal/trustslice internal/quorumsync`
- `go vet ./internal/runtrace/... ./internal/barebone/... ./internal/trustslice/... ./internal/quorumsync/...`
- `go test -count=1 ./internal/runtrace/... ./internal/barebone/... ./internal/trustslice/... ./internal/quorumsync/...`
