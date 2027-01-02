# Batch 62: `etacheck`, `gatewayexec`, `protohello`, and `advertslice`

## Summary

Adds four cohesive, stdlib-only Go leaf packages in `projects/nexus-p2p-network/P2P-AI-Gateways/Go`:

1. **`internal/etacheck`** (`R-012`, `R-015`):
   - Bounded, concurrency-safe ETA residual ring-buffer tracker computing MAE, nearest-rank P90 absolute error, and signed mean bias (`estimate - actual`) without `NaN`/`Inf`.
   - Honest reporting labels (`eta_estimate_vs_actual`, `predicted_eta_estimate`, `measured_actual_latency`, `MixesWithTaskAccuracy: false`) so runtime ETA regression is never mixed into LLM task quality.
   - Tier-output quality comparison against baseline prompt/response metrics (`PromptDigest` SHA-256 binding, deterministic rule-pass check, calibrated judge gate, latency ratio, byte delta, and normalized quality/groundedness floors).

2. **`internal/gatewayexec`** (`R-023`, `CCR-6`):
   - Policy and execution-spec validator for a separately sandboxed gateway tool executor (`GateMode` default `off`, separate from `GATEWAY_EXEC`).
   - Enforces `CCR-6` `net.none` with loopback-only namespace and no DNS/proxy, `cap_drop: ALL` with empty `CapAdd`, `no-new-privileges`, read-only rootfs, non-root UID, default seccomp, Landlock write confinement, pinned manifest and `sha256` image digest.
   - Argv-only shell refusal (`UseShell=true` and shell basenames refused), environment hardening (`LD_*`/`DYLD_*`/`PATH`/`ENV`/`BASH_ENV`/`IFS` blocked), CPU/RAM/PID/wall-time/payload/output bounds, MCP write/exec exclusion, and per-tenant/per-key/per-run `0700` read-only staging isolation.

3. **`internal/protohello`** (`CPP/docs/TODO.md:5/6/14`):
   - Anti-downgrade protocol version-range negotiation picking the highest mutual version at or above local floor and intersecting only allow-listed features.
   - `PeerIdentity` derivation and `HELLO`/`CHALLENGE`/`RESPONSE` validator using 32-byte `crypto/rand` nonces, bounded pending + consumed replay caches, expiry/clock-skew checks, and domain-separated length-prefixed Ed25519 verification.
   - Strict JSON decoding (`DisallowUnknownFields`, trailing-token refusal, frame byte caps) and schema validators for closed-kind token-streaming events (valid UTF-8, monotonic sequence) and bounded worker resource policies.

4. **`internal/advertslice`** (`ADR-054`, `ADR-039`, `PRC-F-20`):
   - Handshake `limits` validator (`max_tokens`, `max_body_bytes`, `max_concurrent`, `outside_concurrency_cap`) supporting ADR-054 U1/U2 and keeping last known state on busy responses.
   - `verify_p2p_advert` validator enforcing closed role allow-list, ADR-039 `open_slots` ceilings and role restrictions, and `mac` ↔ `macos` OS normalization.
   - Cross-node MoE expert-slice assignment checker guaranteeing exclusive `(layer, expert)` ownership, healthy known nodes, per-node expert caps, overflow-safe `math/bits.Add64` RAM accumulation, `RAMFloorMiB` headroom, and optional full-grid coverage.

## Security & Bounds

- Explicit `needs` / `fails` / `provide` capability contracts in every production file header.
- Zero external dependencies (Go stdlib only), zero subprocess execution, zero unsafe/syscall/math-rand usage, zero plaintext HTTP literals or embedded credentials.
- `CWE-20` / `CWE-22` / `CWE-78` / `CWE-190` / `CWE-250` / `CWE-294` / `CWE-330` / `CWE-347` / `CWE-369` / `CWE-400` / `CWE-639` / `CWE-693` / `CWE-757` / `CWE-918` bounds enforced across identifiers, digests, timestamps, buffers, vectors, nonces, JSON frames, sandboxes, slots, and MoE cluster slices.

## Validation

- `gofmt -l internal/etacheck internal/gatewayexec internal/protohello internal/advertslice`
- `go vet ./internal/etacheck/... ./internal/gatewayexec/... ./internal/protohello/... ./internal/advertslice/...`
- `go test -count=1 ./internal/etacheck/... ./internal/gatewayexec/... ./internal/protohello/... ./internal/advertslice/...`
- Static forbidden-token scan across the 4 new production `.go` files.
