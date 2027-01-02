# Batch 61: `paydual`, `loopcouncil`, `embodiedpack`, and `peerdrift`

## Summary

Adds four cohesive, stdlib-only Go leaf packages in `projects/nexus-p2p-network/P2P-AI-Gateways/Go`:

1. **`internal/paydual`** (`P2P-NEXT-PAY-01/02/03`):
   - Dual-copy P2P usage receipt validator verifying identical usage payloads, registered enabled chains, clock-skew bounds, and domain-separated Ed25519 signatures from two distinct keys (`payer != provider`).
   - Free-without-wallet admission for zero-cost usage and strictly opt-in (`AutoPayEnabled: false`) auto-pay spending-cap guards (per-tx and overflow-safe session caps via `math/bits.Add64`).
   - Exact overflow-safe proportional multi-contributor batch settlement (`math/big` + deterministic Hamilton largest-remainder allocation) enforcing `sum(splits) == total`.
   - Bounded 13-chain registry (`MaxChains = 13`) and concurrency-safe fail-closed `O(1)` receipt index.

2. **`internal/loopcouncil`** (`P2P-NEXT-LOOP-03`):
   - Maker/Checker peer verification rejecting case-folded `maker == checker`, item/digest mismatches, backdated checks, and unapproved attestations.
   - Deterministic LLM-Council quorum tallying with duplicate-voter and maker self-vote refusal, overflow-safe ballot weight sums, fail-closed tie-breaks (`TieBreakReject` default, `TieBreakAbstain` optional), and canonical SHA-256 `TallyDigest`.
   - Strict forward-only Kanban human-gate state machine (`draft -> proposed -> checked -> approved -> done`) blocking jumps directly to `approved` or `done` and requiring independent human confirmation.

3. **`internal/embodiedpack`** (`ENW-21`, `ENW-28`):
   - `embodied-pack` / `nxdb-pack` community hub descriptor validator checking SPDX license allow-list membership, non-zero SHA-256 provenance and Merkle root digests, pinned publisher key binding, size/tag limits, and timestamp bounds.
   - Consented, independently witnessed (domain-separated Ed25519, `witness != submitter`), value-stripped replay-to-training-row sanitizer using linear-time RE2 patterns to strip credentials, bearer/provider tokens, private-key blocks, emails, IPv4/IPv6 addresses, and Windows/POSIX/UNC/home paths.

4. **`internal/peerdrift`** (`PRC-F-20/21/37`):
   - Opt-in (`default_enabled=false`) Nexus automatic peering advert validator enforcing encrypted schemes (`https`, `quic`, `tls`), SSRF-safe public-endpoint checks by default (`AllowPrivateEndpoints: false`), TTL/clock-skew limits, optional model allow-list, and Ed25519 signature verification with optional pinned `TrustedPeers`.
   - Redundant shard-stage sampling drift scorer (`L1` mean and `Linf` tolerance gate rejecting NaN/Inf, overflow diffs, mismatched lengths, and self-sampling) plus quorum quarantine assessment re-evaluating tolerances against policy to prevent spoofed verdicts.

## Security & Bounds

- Explicit `needs` / `fails` / `provide` capability contracts in every production file header.
- Zero external dependencies (Go stdlib only), zero shell/subprocess execution, zero hardcoded credentials.
- `CWE-20` / `CWE-190` / `CWE-284` / `CWE-345` / `CWE-400` / `CWE-532` / `CWE-918` bounds enforced across identifiers, digests, timestamps, chains, receipt indices, ballots, history logs, descriptors, value maps, endpoints, vectors, and sampler report batches.

## Validation

- `gofmt -l internal/paydual internal/loopcouncil internal/embodiedpack internal/peerdrift`
- `go vet ./internal/paydual/... ./internal/loopcouncil/... ./internal/embodiedpack/... ./internal/peerdrift/...`
- `go test -count=1 ./internal/paydual/... ./internal/loopcouncil/... ./internal/embodiedpack/... ./internal/peerdrift/...`
- Static pattern scan across the 4 new production `.go` files for `math/rand|os/exec|syscall|unsafe|password|secret|api_key|http://`.
