# Batch 60: `compneg`, `secscan`, `mtlsplan`, and `wanaware`

## Summary

Adds four cohesive, stdlib-only Go leaf packages in `projects/nexus-p2p-network/P2P-AI-Gateways/Go`:

1. **`internal/compneg`** (`R-042`, `NEXT_TODO.md:399`):
   - Adaptive compression negotiation across `zstd`, `lz4`, `gzip`, and `identity` with bounded peer capability intersection.
   - Enforces the `< 512 B` payload-size threshold (`identity`) and skips already-compressed payloads.
   - Provides `BombGuard` (`MaxCompressedBytes`, `MaxDecompressedBytes`, `MaxExpansionRatio`) plus `SafeGzipDecompress` bounded via `io.LimitReader` (`CWE-409`).

2. **`internal/secscan`** (`tool-capability-plan.md:175`):
   - Offline `sec-scan` toolkit contract normalizing static-analysis (`sast`), credential-leak (`credential`), and dependency-audit (`dep_audit`) findings into deterministically sorted, bounded SARIF-shaped records with `MarshalReportBounded`.
   - Argv-only offline command builder for `ruff`, `eslint`, and `shellcheck` locked to `net.none` with pinned SHA-256 rule bundle digests, flag allow-lists, workspace-relative target checks, and shell metacharacter refusal (`CWE-78` / `CWE-88` / `CWE-918`).

3. **`internal/mtlsplan`** (`NEXT_TODO.md:375/376`, `docs/security-model.md`):
   - Strict mTLS 1.3 `BuildTLSConfig` unconditionally forbidding plaintext fallback, skip-verify settings, and TLS versions below 1.3 (`CWE-295` / `CWE-319`).
   - `VerifyPeerCertificate` enforcing CA chain validation, revocation-snapshot freshness, serial revocation, max certificate lifetime, rotation grace window, and exact SPIFFE URI SAN binding (`spiffe://<trust-domain>/peer/<peer-id>`).
   - Domain-separated Ed25519 signed execution plan (`P2PGPU-MTLSPLAN-V1`) verification with expiry, clock-skew bounds, and an `O(1)` bounded LRU nonce/replay cache (fail-closed by default; opt-in `AllowLRUEviction`, `CWE-294` / `CWE-400`).

4. **`internal/wanaware`** (`NEXT_TODO.md:400`):
   - Fail-closed WAN-aware placement admission evaluator checking measured RTT, jitter, packet loss, loss-derated effective throughput, sample freshness, and overflow-safe activation-tensor wire budgets (`CWE-190` / `CWE-400`).
   - Rejects cross-WAN pipeline splits by default (`AllowCrossWANSplit: false`) and strictly ranks local > LAN > WAN tiers before step latency and throughput (`4-Corner Square Gate`, `Black-Hole v7.1`).

## Security & Bounds

- Explicit `needs` / `fails` / `provide` capability contracts in every production file header.
- Zero external dependencies (Go stdlib only), zero shell/subprocess execution, zero hardcoded credentials, zero unchecked errors.
- `CWE-20` / `CWE-400` / `CWE-409` bounds enforced across identifiers, codec lists, findings batches, serialized JSON reports, LRU caches, candidate sets, and compression expansion ratios.
- Aligns with the 4-Corner Square Gate and `Black-Hole v7.1` minimal-surface invariants.

## Validation

- `gofmt -l internal/compneg internal/secscan internal/mtlsplan internal/wanaware`
- `go vet ./internal/compneg/... ./internal/secscan/... ./internal/mtlsplan/... ./internal/wanaware/...`
- `go test ./internal/compneg/... ./internal/secscan/... ./internal/mtlsplan/... ./internal/wanaware/...`
- Static pattern scan across the 4 new production `.go` files for `math/rand|os/exec|syscall|unsafe|password|secret|api_key|http://`.
