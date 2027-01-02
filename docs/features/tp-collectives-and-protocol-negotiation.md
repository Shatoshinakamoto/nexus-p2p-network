# Tensor-Parallel Collective Evaluator & Protocol Version Negotiation (`NEXT_TODO.md:402`, `PRC-G-13`)

## Status

- **`internal/tpcollect/plan.go`** (`NEXT_TODO.md:402`): ring collective cost model (`all_reduce`, `all_gather`, `reduce_scatter`) that refuses tensor parallelism unless pipeline parallelism is already measured and the estimated step time strictly improves over the pipeline baseline.
- **`internal/protoneg/negotiate.go`** (`P2P-AI-Distributed/CPP/docs/TODO.md:5`, `PRC-G-13`): mutual inclusive version-range negotiation `[min, max]` with downgrade-floor protection and allow-listed feature intersection.

## Security Controls

- **Anti-downgrade (`CWE-757`, `NIST SC-8`)**: `protoneg.Negotiate` enforces `minFloor` even when both peers advertise an older mutual version.
- **Bounds & fail-closed validation (`CWE-20`, `CWE-400`)**: caps ranks (`<= 64`) and feature arrays (`<= 32`), rejects non-finite bandwidth/RTT, inverted ranges, and unknown features.

## Wiring Status

Standalone tested packages ready for future multi-stage runtime and handshake wiring without altering default gateway behavior.
