# Partial-row closure and residual tracker, set A (2026-12-12)

Scope: the `[~]` rows of `NEXT_TODO.md` (52 rows; the two other `[~]` hits are the legend text at lines 16 and 18).
`docs/universal-architecture.md`, `docs/security-model.md`, `docs/protocol-and-api.md` and `docs/SECURITY.md` contain no
`[~]` rows (checked by grep), so nothing changed there.

**Closed** (28 rows) means the work the row itself describes is built and its cited evidence exists in the repo
(each cited `HistoryTest/runs/...` folder and file was checked to exist). It does not mean everything nearby is done:
every missing piece is an unchecked `PRC-A-nn` item below, and each closed row names its ids at the end of the row.
**Left partial** (24 rows) are rows whose own described work is not built; they stay `[~]`.

Kinds: **PC** = needs the owner's Windows PC or a real live run (Linux Docker Engine host, real model, two hosts);
**BUILD** = code not written; **HW** = hardware the project does not have; **OWNER** = owner decision, deployment or
credential. No code was built in this pass and no tests were run; nothing here is new test evidence.

## NEXT_TODO.md

- [ ] PRC-A-01 (PC) Live acceptance of Hermes against the gateway on an external Hermes install (row: Hermes integration).
- [x] PRC-A-02 (BUILD) Shared multi-replica blob storage for gateway uploads. Built 2026-12-12: `GATEWAY_UPLOAD_SHARED` (shared volume + Redis lock/version per index, [upload-sessions.md](../features/upload-sessions.md) section 8); [race run](../../HistoryTest/runs/2026-12-12_132714Z_gateway_3ec0670/RUN.md) 81/0, [module run](../../HistoryTest/runs/2026-12-12_132751Z_gateway_3ec0670/RUN.md) 10/10 packages. Live two-host NFS run: PC-RS-1 (page B).
- [ ] PRC-A-03 (PC) Docker upload-lifecycle run.
- [ ] PRC-A-04 (PC) Live real-gateway web artifact download check.
- [ ] PRC-A-05 (PC) More than two nodes: overload and aggregate-VRAM enforcement stress run.
- [x] PRC-A-06 (BUILD) Replicas Phase 2: shared sessions/queues in Redis and multi-replica attached-node reservations. Built 2026-12-12: `GATEWAY_NODE_SESSIONS=shared` (sessions in Redis, any replica answers any node call by forwarding to the holder) and `GATEWAY_RELAY_SHARED_VRAM` ([gateway-replicas.md](../features/gateway-replicas.md) sections 3.2-3.3); [race run](../../HistoryTest/runs/2026-12-12_132714Z_gateway_3ec0670/RUN.md) 81/0, [module run](../../HistoryTest/runs/2026-12-12_132751Z_gateway_3ec0670/RUN.md) 10/10 packages. Queues/events fully in Redis (no home replica) stay optional: PRC-B-01a. Live runs: PC-RS-2, PC-RS-3 (page B).
- [ ] PRC-A-07 (PC) Two-machine LAN/WAN sharded run (S2/S4).
- [ ] PRC-A-08 (HW) CUDA and ROCm sharded builds verified on real hardware.
- [ ] PRC-A-09 (OWNER) Sharded production-readiness sign-off.
- [ ] PRC-A-10 (HW) CUDA, ROCm/HIP and Apple Metal stage-executor builds on real hardware.
- [ ] PRC-A-11 (OWNER) WAN public-CA certificates for TLS.
- [ ] PRC-A-12 (PC) Two-host LAN/WAN TLS stages 2-3 (also covers the TLS verification row).
- [ ] PRC-A-13 (PC) Linux Docker Engine host run of `p2p-network-check.py` and the `docker-p2p` port/isolation assertions (rows: network-check probes, no published host ports, canary preflight, exact network membership, ephemeral ports).
- [x] PRC-A-14 (BUILD) `--backend gpu` Compose reservations (closed 2026-12-12 in [page E](PARTIAL-ROW-CLOSURE-2026-12-12-E.md) commit `64d722e`; re-verified 2026-12-25 with `GpuBackendTests` + ROCm `--gpu-vendor rocm` in `scripts/test_p2p_runner.py`). Live GPU run is `PRC-E-01` (PC).
- [x] PRC-A-15 (PC) Real-model Docker streaming run (OpenAI and Ollama-compatible). **Passed on the PC 2026-12-12**, run `2026-12-12_222645Z_docker_089816a` (PC pass archive `pc-pass-runs-2026-12-12e.zip`): real-model streaming on OpenAI (`/v1/chat/completions`, `/v1/completions` SSE) and Ollama (`/api/chat`, `/api/generate` NDJSON) routes.
- [x] PRC-A-16 (PC) Real-model Docker cancellation run. **Passed on the PC 2026-12-12**, run `2026-12-12_222645Z_docker_089816a` (PC pass archive `pc-pass-runs-2026-12-12e.zip`): real-model cancellation: 6 abandoned streams each released their slot within 8 s (per-key limit 4), then a normal request completed.
- [ ] PRC-A-17 (PC) Real-model `--real-model` load run.
- [ ] PRC-A-18 (PC) 24 h soak.
- [ ] PRC-A-19 (PC) Playwright run across the other node images plus streaming/job-record browser assertions.
- [ ] PRC-A-20 (HW) macOS hardware runs.
- [ ] PRC-A-21 (PC) Docker run with a real embedding model.
- [x] PRC-A-22 (BUILD) Choose stages from approved peers at the request's trust level; wire the plan journal into the scheduler so an expired lease is re-placed.
  Built 2026-12-12: P2P-AI-Gateways/Go/internal/gateway/plan_place.go (new: Registry.TrustOfPeer, PlanJournal.Expired, Gateway.replaceExpiredPlans), plan_sign.go (journal line now keeps stages, trust, auto, supersedes; adminSignPlanMeta), nxm_plans.go (stage candidates only from attached, still-approved peers whose node level meets the request's level = key min_trust raised by X-P2P-Trust; no lower-level fallback), server.go (maintainLoop calls replaceExpiredPlans, so an expired auto plan is re-placed once with a fresh plan, and a gap leaves it pending); tests plan_place_test.go. `go test ./internal/gateway` PASS (146 s); new tests TestPlacementFiltersByTrust, TestExpiredLeaseIsReplaced, TestReplacementWaitsForEligiblePeer PASS. Only auto-placed plans (POST /v1/admin/plans/auto) are re-placed; hand-written plans are not. Not archived in HistoryTest yet. Real-fleet run not done.
- [ ] PRC-A-23 (OWNER) KMS/HSM custody for the plan-signing key (`TODO(security)`).
- [ ] PRC-A-24 (HW) CUDA/ROCm/Metal per-backend runners.
- [x] PRC-A-25 (OWNER) GitHub Actions CI gating.
  Closed 2026-12-26: every job passed in [run 51941691355](https://github.com/Shatoshinakamoto/nexus-p2p-network/actions/runs/51941691355) of 2026-12-26 on `main` (f66277201), image publishing included. The fuzz job that this row also named is PRC-B-06.
- [x] PRC-A-26 (BUILD) Go node fuzz targets.
  Built 2026-12-12: Go fuzz targets in P2P-AI-Nodes/Go/{embodiedpack,embodiedscope,receiptlog,labattest}/fuzz_test.go and internal/node/fuzz_decoders_test.go (join file); gateway internal/gateway/fuzz_decoders_test.go, internal/syncfabric/fuzz_test.go, internal/contextpool/fuzz_test.go. Each run `go test <pkg> -run='^$' -fuzz=^FuzzX$ -fuzztime=20s`: 12 targets, all PASS, no crash found. Not archived in HistoryTest yet. Coverage-guided CI job stays PRC-A-25/B-06.

## Left partial (still `[~]` in NEXT_TODO.md, with reason)

- Project/session APIs ... failover: cross-node running-job failover not built.
- End-to-end file-to-artifact workflow tests ...: cross-node recovery, Linux Docker and two-host acceptance not done.
- Audit every package and route ...: per-row traceability audit not written.
- Complete durable state, Redis multi-replica ...: Replicas Phase 2 not built.
- CapabilityAgent/ResourceMonitor: AMD, Intel and macOS real-hardware probes not done.
- Docker acceptance on Linux Engine and Windows ... two-host LAN: Linux and two-host not done.
- Update the requirements traceability matrix: per-row refresh not done.
- Re-run all claims against the current branch: Linux, macOS, multi-host runs not done.
- GitHub Actions invokes the same runner ...: clean-checkout Ubuntu/macOS runs not done.
- `--keep/--logs/--model/--backend cpu|gpu/...` options: `--backend gpu` not built.
- Shared result format, fail CI on skipped tests: CI gating not in place.
- Structured redacted logs across languages and Structured JSON logs with event IDs: JSON node and web-app logs not built.
- Verify model SHA-256 at each worker: same-FD hash-and-load (TOCTOU) not built.
- Gateway control API for placement/plans: dynamic stage selection not built.
- Session cancellation and bounded cleanup: network-path cancellation not built.
- Next: ROCm/HIP, Vulkan, Metal: ROCm and Metal not done.
- Chaos tests: Docker daemon restart and disk/memory exhaustion not done.
- Dependency/license review, SBOM, provenance: live GHCR publish, SLSA, multi-arch, decisions not done.
- Public network abuse policy ...: operator policies not done (MFA binding and shared ledger built 2026-12-12, PRC-B-31/32).
- A7 (Windows and Linux P2P Docker run) and A9 (each node language against real Ollama): Linux host runs not done.
- Node hot path first (queue 11-13): ctx buckets (A2) open.
- `BenchmarkRank1024`, R-1 moves and R-2: R-1 moves and R-2 not done.
