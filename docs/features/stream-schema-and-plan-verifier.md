# Token Streaming Schema & Execution-Plan Verifier (`CPP/docs/TODO.md:14`, `NEXT_TODO.md:376`)

## Status

- **`internal/streamschema/events.go`** (`P2P-AI-Distributed/CPP/docs/TODO.md:14`): closed allow-list validator for token-stream events (`token`, `done`, `error`, `cancelled`, `heartbeat`) with strict monotonic sequencing, UTF-8 checks, size caps, and bounded `ResourcePolicy` ceilings.
- **`internal/planverify/verifier.go`** (`NEXT_TODO.md:376`): Ed25519 execution-plan verifier with length-prefixed `P2PGPU-PLAN-V1` domain separation, peer binding, expiry/skew checks, and fail-closed replay-nonce caching.

## Security Controls

- **Replay & signature safety (`CWE-294`, `CWE-345`, `CWE-347`)**: `planverify` refuses saturated nonce caches instead of evicting live nonces, and rejects tampered, expired, replayed, or wrong-peer plans.
- **Closed schema & bounded resources (`CWE-20`, `CWE-400`)**: `streamschema` caps chunk bytes (`64 KiB`), error-code characters (`64`), VRAM/RAM budgets, CPU percent (`<= 100`), concurrency, and wall-clock limits.

## Wiring Status

Standalone tested libraries ready for worker/head protocol wiring without changing default runtime behavior.
