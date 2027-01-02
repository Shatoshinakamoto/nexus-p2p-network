# Pipeline Safety Leaves & `PeerHello` Mutual Handshake

Status: Library leaves implemented and unit-tested (not yet wired into live gateway HTTP/RPC handlers).

## Scope

1. **Output Parity Checker (`NEXT_TODO.md:378`)** — `P2P-AI-Gateways/Go/internal/paritycheck`
   - Compares distributed stage tokens and optional top-1 logit margins (integer micro-units, zero float drift) against a single-machine baseline while requiring pinned model, runtime, and compiler versions (`CWE-20`, `NIST AU-10`).

2. **Fenced-Epoch Stage Leases (`NEXT_TODO.md:379`)** — `P2P-AI-Gateways/Go/internal/stagelease`
   - Issues monotonically fenced leases with CSPRNG 16-byte nonces (`CWE-294`, `CWE-362`, `CWE-367`), tenant isolation (`CWE-639`), peer-crash expiry (`FailPeer`), cancellation, and bounded retries (`DefaultMaxRetries = 3`, `CWE-400`).

3. **3+ Stage Pipeline Validator (`NEXT_TODO.md:381`, `402`)** — `P2P-AI-Gateways/Go/internal/pipelinestage`
   - Validates contiguous non-overlapping `[StartLayer, EndLayer)` coverage across distinct healthy peers within memory budgets and gates `TensorParallelismAllowed` on `>= 3` stages plus a measured positive baseline.

4. **Ed25519 `HELLO`/`CHALLENGE` Handshake (`P2P-AI-Distributed/CPP/docs/TODO.md:6`)** — `P2P-AI-Gateways/Go/internal/peerhello`
   - Binds `peer-<24 hex>` IDs to SHA-256 of the Ed25519 public key, uses single-use 32-byte CSPRNG nonces (`CWE-330`, `CWE-294`), domain-separated netstring transcripts (`CWE-347`), bounded clock skew (`60 s`), and a capped pending challenge map (`4,096`).
