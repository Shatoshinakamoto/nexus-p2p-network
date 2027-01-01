# Batch 59: `waitdag`, `poolgroup`, `dircaps`, and multi-arch `slsaprov`

## Summary

Extends two existing packages and adds two cohesive, stdlib-only Go leaf packages in `projects/nexus-p2p-network/P2P-AI-Gateways/Go`:

1. **`internal/waitboard/waitdag.go`** (`WAIT-03..06`, `nexus.wait_state.v1` interop with `nexus-engine`):
   - `WaitDAGSession` enforcing up to `32` concurrent timers per session and a hard `<= 900 s` cap per timer.
   - `SelectNextSiblingBranch` picking the highest-priority ready sibling branch (tie-broken by `branch_id`) while ticking waiting branches and skipping `interrupts_foreground` branches (`CCR-1`).
   - Strict `WaitStateEnvelopeV1` validation, marshaling (emitting non-`null` JSON arrays for Rust `serde` interop), and unmarshaling (`DisallowUnknownFields`, trailing-token check, 64 KiB cap, 64 station WIP cap).

2. **`internal/poolgroup`** (`NSR-20..26`):
   - `Build` constructs validated `PoolGroup` records with contiguous `[0, TotalLayers)` slice cover, summed VRAM, bottleneck measured tok/s, and min-member concurrency cap (`NSR-24`).
   - `PlaceTier` applies dual VRAM and measured-speed gates so slow or unmeasured pools never claim apex (`NSR-21`).
   - Lowest-member trust (`Trust` = min member trust) with `CanRoutePrivate` / `EligibleForTrust` blocking mixed-trust private routing (`NSR-26`, `CWE-863`).
   - `RecordMemberDeparture` fails the group fast with `NeedsReplan = true` and clears the claimed tier (`NSR-23`).
   - `SplitCredits` performs overflow-safe 128-bit largest-remainder allocation proportional to `layers * duration_ms` with exact total conservation (`NSR-25`, `CWE-682`).

3. **`internal/dircaps`** (`NR-17`):
   - `Tracker` enforces per-operator (`MaxPerOperator = 3`), per-orchestrator (`MaxOrchPerOperator = 1`), and per-address (`MaxPerAddr = 5`) caps with canonical IP/IPv4-mapped/host:port normalization.
   - Backed by generic bounded `O(1)` LRU maps (`MaxEntries <= 65536`) preventing unbounded memory growth under cardinality floods (`CWE-400`).
   - Opt-in `RateLimitsEnabled` switch (default `true`, parsed via `ParseRateLimitsSwitch`). Identity validation always runs even when limits are switched off.

4. **`internal/slsaprov/multiarch.go`** (`MASTER-TODO:214`):
   - Validates SLSA v1.0 multi-arch provenance digest manifests covering `linux/amd64`, `linux/arm64`, and `windows/amd64`.
   - Fails closed on missing architectures (`ErrMissingArch`), duplicate platforms or entry names (`ErrDuplicateArch` / `ErrInvalidProvenance`), untrusted/empty builder allow-lists, mutable `:latest` repo tags, and unpinned digests not matching lowercase `sha256:<64 hex>` (`ErrUnpinnedDigest`).
   - Includes strict `ParseMultiArchManifestJSON` and `EnvelopeFromManifest` interoperability with existing `Verify`.

## Security & Bounds

- Explicit `needs` / `fails` / `provide` capability contracts in every file header.
- Zero external dependencies (Go stdlib only), zero `math/rand`, zero shell invocations, zero hardcoded credentials, zero unchecked errors.
- `CWE-20` / `CWE-400` bounds enforced across all identifiers, payload sizes, counts, floats, and arithmetic.
- Aligns with the 4-Corner Square Gate and `Black-Hole v7.1` minimal-surface invariants.

## Validation

- `gofmt -l internal/waitboard internal/poolgroup internal/dircaps internal/slsaprov`
- `go vet ./internal/waitboard/... ./internal/poolgroup/... ./internal/dircaps/... ./internal/slsaprov/...`
- `go test ./internal/waitboard/... ./internal/poolgroup/... ./internal/dircaps/... ./internal/slsaprov/...`
- `python scripts/setup_bundle.py check`
