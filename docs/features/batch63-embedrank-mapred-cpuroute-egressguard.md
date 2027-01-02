# Batch 63: `embedrank`, `mapred`, `cpuroute`, and `egressguard`

## Summary

Adds four cohesive, stdlib-only Go leaf packages in `projects/nexus-p2p-network/P2P-AI-Gateways/Go`:

1. **`internal/embedrank`** (`docs/features/tool-capability-plan.md:170`):
   - Cosine-similarity embedding tool shortlist ranker with overflow-safe max-abs scaled norms, NaN/Inf/dimension-mismatch guards, duplicate-ID and control-character rejection, configurable `MinSimilarity` floor, and deterministic tie-breaking (descending `Score`, ascending `ID`).
   - `EvaluatePromotion` gate that refuses to replace the lexical baseline unless the embedding scorecard has sufficient samples, a valid model ID, no error-rate or MRR regression, and strictly improved metrics (`HitRate` or `MRR`).
   - Complements the minimal `internal/toolrank` helper without modifying it.

2. **`internal/mapred`** (`docs/architecture.md:207`, `docs/features/long-text.md`):
   - Bounded context-sharded `map_reduce` planner (`PlanShards`) enforcing shard byte/token/count caps, conservative 2-byte/token estimation (`EstimateTokens`), UTF-8/boundary-safe splitting, SHA-256 duplicate chunk deduplication retaining all alias citations, and overflow-safe `math/bits` accumulation against `TotalTokenBudget`.
   - Deterministic apex synthesizer (`Synthesize`) enforcing exact shard coverage (no missing, duplicate, or unknown shards), per-shard citation allow-list verification (preventing fabricated or cross-shard citation IDs), `apexTokenBudget`, and SHA-256 synthesis digesting invariant to worker reply order.

3. **`internal/cpuroute`** (`PRC-C-03`, `R-006`):
   - CPU inference node capability and admission planner enforcing `CCR-1` (`ReservedCores >= 1`) and `FLM-05` (`ReservedRAMMiB >= 1024 MiB`, 1 GiB) floors that cannot be lowered via policy.
   - Honestly distinguishes `ollama-cpu` (`ollama_cpu_lane`) from `native-cpu` (`dedicated_native_cpu_lane`), refusing `native-cpu` unless `NativeCPUReady` and (by default) `NativeParityVerified` are true, and flagging explicit `FallbackUsed` when falling back across lanes.

4. **`internal/egressguard`** (`docs/production-readiness.md:32/34`, `docs/features/egress-proxy.md:173/174`, `docs/features/reach-post-quantum.md`):
   - Post-quantum key-exchange gate (`CheckPostQuantum`, `CheckTLSState`) enforcing TLS 1.3 with `tls.X25519MLKEM768` (`post_quantum_required`) without trusting self-reported label strings.
   - Strict IP/CIDR classifier (`ClassifyAddr`, `ClassifyIP`, `ClassifyCIDR`) unmapping IPv4-mapped IPv6 literals, rejecting IPv6 zones, blocking loopback, link-local, RFC1918, cloud metadata (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`), CGNAT, IPv6 ULA, multicast, reserved, and transition ranges (`64:ff9b::/96`, `2001::/32`, `2002::/16`), plus CIDR supernet overlap smuggling (`address_not_allowed`).
   - Deny-by-default RBAC and strong-MFA step-up verifier (`AuthorizeAction`) mandating recent (`<= 5m` default, `<= 15m` max) approved MFA (`totp`, `webauthn`, `passkey`, `fido2`) for `apply` and `admin` actions with clock-skew and scope checks.

## Security & Bounds

- Explicit `needs` / `fails` / `provide` capability contracts in every production file header.
- Go standard library only; zero `os/exec`, `math/rand`, `syscall`, `unsafe`, or plaintext HTTP literals.
- `CWE-20` / `CWE-117` / `CWE-190` / `CWE-287` / `CWE-295` / `CWE-306` / `CWE-327` / `CWE-369` / `CWE-400` / `CWE-613` / `CWE-863` / `CWE-918` controls enforced across all four packages.

## Validation

- `gofmt -l internal/embedrank internal/mapred internal/cpuroute internal/egressguard`
- `go vet ./internal/embedrank/... ./internal/mapred/... ./internal/cpuroute/... ./internal/egressguard/...`
- `go test -count=1 ./internal/embedrank/... ./internal/mapred/... ./internal/cpuroute/... ./internal/egressguard/...`
