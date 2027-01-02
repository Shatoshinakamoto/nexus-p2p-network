# Batch 45 — Dynamic Starter Packs, WaitBoard MCP Tools & Rubric Distillation Gate

Adds Go gateway parity with `nexus-engine` `batch629` across `U40`, `U41`, and `U42`:

- **`internal/domainpacks/dynamic.go`:** validates user-supplied `nexus.custom-domain-packs.v1` JSON manifests (max `256 KiB` / `64` packs, `DisallowUnknownFields`, mandatory `default_enabled: false` and `silent_download_allowed: false`, known MCP IDs & hardware profiles only).
- **`internal/waitboard/mcp.go`:** 5 native MCP tool schemas (`nexus_wait_register`, `nexus_wait_list`, `nexus_wait_cancel`, `nexus_wait_event`, `nexus_wait_ready`) with tenant strictly bound outside untrusted tool JSON (`CWE-639`).
- **`internal/benchmeta/distill_gate.go`:** exact integer `ComputeUniversalScoreU(Q, B)` (`floor(1000 * Q^0.75 * B^0.25)`) and `EvaluateDistillSample` (`w_judge` calibration + `spatial-cad-blueprint-v2` draft-only banner cap at `3/10`).
- **Gateway HTTP routes (`wait_pack_bench_api.go`):** `GET /v1/agent/waits/mcp-tools`, `POST /v1/agent/waits/mcp-call`, `POST /v1/packs/validate-custom`, `POST /v1/bench/distill-gate` (authenticated via `g.auth`, `64 KiB` cap, strict JSON).
