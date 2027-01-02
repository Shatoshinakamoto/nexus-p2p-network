# Batch 42: Sharding, mTLS 1.3 Pinning, Direct Activation Audit, WAN Bench, Sweep Matrix, ETA/Quality & Offline `sec-scan`

Status: Library leaves implemented and unit-tested (not yet wired into live gateway HTTP/RPC routes).

## Scope

1. `internal/stageshard` (`NEXT_TODO.md:374`) — constant-time SHA-256 model equality and disjoint exact tensor-set verification (`CWE-345`, `CWE-494`).
2. `internal/mtlspin` (`NEXT_TODO.md:375`) — strict TLS 1.3 mutual-auth config builder (forbids plaintext fallback & `InsecureSkipVerify`) + CA chain, revocation, rotation grace, and SHA-256 cert-to-peer-ID binding (`CWE-295`, `CWE-297`, `CWE-319`).
3. `internal/directroute` (`NEXT_TODO.md:377`) — verifies `GatewayBytesCarried == 0` and bounded returned token IDs (`CWE-200`, `CWE-400`).
4. `internal/wanbench` (`NEXT_TODO.md:382`) — requires raw samples, sorted median RTT, limitations, and `>= 5` cross-host runs before claiming WAN viability (`NIST AU-10`).
5. `internal/quantmatrix` (`NEXT_TODO.md:392`) — deterministic 5-axis sweep matrix capped at `256` configs (`CWE-400`).
6. `internal/etaquality` (`docs/MASTER-TODO.md:130`, `R-012` / `R-015`) — integer micro-unit ETA `MAE`/`MAPE` (`role = "eta_regression"`, separate from LLM accuracy) + calibrated-judge tier output gate.
7. `internal/secscanpack` (`docs/features/tool-capability-plan.md:175`) — offline-only SHA-256-pinned scanner manifest validator (`ruff`, `eslint`, `shellcheck`, `gosec`, `bandit`, `semgrep`, `gitleaks`; blocks remote URLs and shell metacharacters, `CWE-78`).
