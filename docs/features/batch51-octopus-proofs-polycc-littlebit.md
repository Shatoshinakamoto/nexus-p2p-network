# Batch 51 — Octopus-SI-OS Recomputed Grants/Proofs, `BloodV2`/`nexus-polycc` Toolchains & Clean-Room `LittleBit` Math

## Summary

- **`internal/openlife/proofs.go`**: clean-room patterns audited from `miuuyy/Octopus-SI-OS` (`947f799`, MIT):
  - Pure recomputed effective-grant intersection (`RecomputeEffectiveGrant`) emitting explicit `GrantRefusal` rows with `narrowed_at_layer` (never trusts mutable run state).
  - Content-addressed proof envelopes (`<= 64 KiB` inline, `> 64 KiB` SHA-256 blob ref with `os.Lstat` symlink refusal, `0600` mode, fsync, and readback digest verification; `CWE-59`, `CWE-345`).
  - Non-blocking `memory.capture.error` poison-pill settlement record.
- **`internal/toolchains/catalog.go`**: expanded `7 -> 9` curated opt-in descriptors adding **`bloodv2-bv2ir`** (`MIT`) and **`nexus-polycc`** (`MIT-with-runtime-exception`, renamed fork of `rysana-os/ftlc` honoring Rysana, Inc.'s `"FTLC"` trademark). Both enforce `default_enabled: false`, `dev_check_only: true`, and `release_compiler_allowed: false`.
- **`internal/littlebit/budget.go`**: clean-room theoretical weight-budget estimator (`0.05..32 bpw` vs FP16; zero non-commercial Samsung code copied) with `422` refusal when sub-1-bit targets are requested for production.
- **`internal/gateway/batch51_api.go`**: wired `POST /v1/openlife/recompute-grant` and `POST /v1/littlebit/estimate-budget` behind `g.auth` + strict 64 KiB JSON decoding.
