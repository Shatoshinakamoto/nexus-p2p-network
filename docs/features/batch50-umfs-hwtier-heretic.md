# Batch 50 — `NEXUS-UMFS-v1`, 3-Axis Hardware Matrix & `Heretic` Opt-In Descriptor

Implements Phase 2 of [MASTER-32-VIDEO-SYNTHESIS-AND-NEXUS-PLAN-2026-12-31.md](https://github.com/Shatoshinakamoto/Nexus-Mono-Repo/blob/main/docs/research/MASTER-32-VIDEO-SYNTHESIS-AND-NEXUS-PLAN-2026-12-31.md) and the [Black-Hole Whitepaper](https://github.com/Shatoshinakamoto/Nexus-Mono-Repo/blob/main/docs/whitepapers/WHITEPAPER-BLACK-HOLE-PROBLEM-OF-LLMS-AND-DECENTRALIZED-STORAGE.md):

- **`internal/umfs/manifest.go`:** validates `nexus.umfs.v1` detached model-format sidecars (`tensors_only_no_pickle`, `tail_4k_nonzero`, `output_norm_check_ok`, `super_weights_preserved`, `modification_receipt`).
- **`internal/hwtier/matrix.go`:** 3-axis placement across 20 PU classes × DDR3..6/HBM/SRAM × HDD/SSD/NVMe, refusing HDD/SATA MoE streaming, isolating homogeneous `Dory 2.0` `loop-k-*` pools (`173 → 67 tok/s` guard), and computing Smith Chart Möbius `Γ = (z-1)/(z+1)`.
- **`internal/heretic/adapter.go`:** opt-in arm's-length `p-e-w/heretic` (`AGPL-3.0-or-later`) CLI-only descriptor (`default_enabled: false`, zero linking/vendoring).
- **Gateway routes (`batch50_api.go`):** `POST /v1/umfs/validate`, `POST /v1/hw/evaluate-placement`, `GET /v1/heretic/descriptor`.
