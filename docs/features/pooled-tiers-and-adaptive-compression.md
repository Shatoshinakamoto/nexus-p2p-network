# Pooled-Tier Config Validator & Adaptive Compression Negotiation (`NSR-20..26`, `R-042`)

## Status

- **`internal/pooltier/config.go`** (`NSR-20..26`, off by default until `NSR-27` multi-machine benchmarks): validates `GATEWAY_POOLED_TIERS`, `GATEWAY_POOL_MIN_TOK_S`, `GATEWAY_POOL_MIN_VRAM_GB`, `GATEWAY_POOL_MAX_MEMBERS`, and `GATEWAY_POOL_ALLOW_MIXED_TRUST` (forbidden for private requests), and exposes `ShouldRoutePrivate` and `QualifiesForTier`.
- **`internal/compressneg/negotiate.go`** (`R-042`, `NEXT_TODO.md:399`): pure-stdlib adaptive codec selector across `none`, `gzip`, `zstd`, and `lz4` honoring per-peer advertised capabilities, gateway opt-in policy (`zstd` and `lz4` default off), incompressible MIME skip list, minimum payload threshold, and ratio-based hysteresis backoff/recovery.
- **`internal/agent/run_policy.go`** (`PRC-F-28d`): pure leaf extraction of `AllowedRunBodyKey` (22 allow-listed `POST /v1/agents/runs` keys) and `ParseEventCursor` (`Last-Event-ID` / `?after=`).

## Security Controls

- **Deny by default (`NIST CM-7`, `CWE-20`)**: `GATEWAY_POOLED_TIERS`, `zstd`, and `lz4` all default off; unrecognized boolean strings and unknown codecs fail closed.
- **Lowest-member trust (`NIST AC-4`, `CWE-863`)**: `GATEWAY_POOL_ALLOW_MIXED_TRUST=true` is rejected, and `ShouldRoutePrivate` returns `false` for mixed-trust, unhealthy, or non-private groups.
- **Resource bounds (`CWE-400`)**: pool members capped at `[2, 16]`, advertised codec lists capped at `8`, event cursors strictly in `[0, maxEvents]`, and compression automatically backs off when compressed/raw ratio `>= 0.95`.

## Wiring Status

These packages are tested standalone libraries ready for gateway wiring once `NSR-27` benchmarks (`pooltier`) and peer `lz4` wire framing (`compressneg`) land. Default gateway runtime behavior is unchanged.
