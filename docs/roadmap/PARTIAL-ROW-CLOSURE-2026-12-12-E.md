# Partial-row closure and residual tracker, set E (2026-12-12)

Scope: the 24 `[~]` rows still open in `NEXT_TODO.md` after pages A to D, plus the one in
`P2P-AI-Distributed/CPP/docs/TODO.md`. Pages A to D are not edited; this page adds to them. The reasons rows were
left are in [page A](PARTIAL-ROW-CLOSURE-2026-12-12-A.md) ("Left partial") and [page D](PARTIAL-ROW-CLOSURE-2026-12-12-D.md).

**Closed** (14 rows) means the work the row itself describes is built and its evidence exists in the repo; every missing
piece is an unchecked `PRC-E-nn` item (or an earlier PRC id) named at the end of the row. **Still `[~]`** (10 rows in
`NEXT_TODO.md` and 1 in the C++ `TODO.md`) are rows whose core code does not exist yet.

Kinds: **PC** = needs the owner's Windows PC or a real live run; **BUILD** = code not written; **HW** = hardware the
project does not have; **OWNER** = owner decision, deployment or credential.

Evidence in this pass: one code change (PRC-A-14, below) tested by [2026-12-12_134635Z_p2p-runner_64d722e](../../HistoryTest/runs/2026-12-12_134635Z_p2p-runner_64d722e/RUN.md)
(unit tests, Docker faked). Every other closure rests on code and archived runs that earlier pages and
[CHANGELOG](../CHANGELOG.md) already cite; they were not re-run. The C++ stage code could not be built here
(CMake cannot fetch zstd, lz4 or libsodium offline), so no C++ change was made.

## Built in this pass

PRC-A-14 built: `scripts/p2p.py` (`gpu_compose_override`, `gpu_stack_env`, `--backend cpu|gpu`, `--gpu-count`; opt-in, default cpu),
`scripts/test_p2p_runner.py` (`GpuBackendTests`, 6 tests; `python3 -m unittest scripts.test_p2p_runner` 62 passed, 0 failed),
`docs/features/docker-gpu-backend.md`, `docs/commands/p2p-docker-smoke.md`. Run: [2026-12-12_134635Z_p2p-runner_64d722e](../../HistoryTest/runs/2026-12-12_134635Z_p2p-runner_64d722e/RUN.md).
Live GPU run: PRC-E-01.

## New items

- [ ] PRC-E-01 (PC) Live `docker-p2p --backend gpu` run on the owner's Windows PC under the GPU safety rules (watch the display, archive in `HistoryTest/`). Nothing runs GPU work in the cloud.
- [x] PRC-E-02 (BUILD) AMD ROCm in containers: `--gpu-vendor rocm` in `scripts/p2p.py` (`gpu_compose_override(count, vendor="rocm")`) maps `/dev/kfd` and `/dev/dri` with `group_add: [video, render]` on Linux while preserving Ollama job bounds; validated in `scripts/test_p2p_runner.py` (87 tests in 3.422s, OK, skipped=4; incl. `GpuBackendTests.test_rocm_override_maps_kfd_and_dri_and_bounds_jobs`). Live ROCm run on Linux hardware remains required.
- [~] PRC-E-03 (BUILD, optional) Queues and events fully in Redis with no home replica (row: durable state; sessions and VRAM are done, PRC-A-06). 2026-12-26: chats (PRC-B-01a) and now embeddings run without the home replica (`shared_embed.go`, `shared_embed_test.go`, `HistoryTest/runs/2026-12-26_134557Z_gateway_bec0678` where they passed; its two failures are other tests, fixed since, [page](../features/gateway-replicas.md) section 3.5). Open: workspace, sandbox and web tools still go through the home replica, and a job ends with the replica that holds its user's connection. Also on main (2027-01-01), a separate library that nothing calls: Progress 2027-01-01: home-less chat jobs already exist in `shared_node_failover.go`; pure-code contract + unit tests for Redis-only non-chat queues/events (`chat`, `embed`, `workspace_tool`, `sandbox_run`, `web_tool`, `model_op`) added in `P2P-AI-Gateways/Go/internal/redisqueue` (netstring HMAC-SHA256 sealing, TTL/skew, bounded depth, monotonic gap-free `SeqTracker`). Remaining `(PC)`: live Redis container run and gateway handler wiring for non-chat kinds.
- [ ] PRC-E-04 (PC) Real run of the AMD probes (`amd-smi`, DXGI) on the owner's PC (RX 7900 XT), recorded as hardware evidence (row: CapabilityAgent).
- [ ] PRC-E-05 (HW) Intel GPU probe on real hardware.
- [ ] PRC-E-06 (HW) Apple Silicon / macOS probe and ResourceMonitor on real hardware.
- [ ] PRC-E-07 (PC) Two-host LAN Docker acceptance run (rows: Docker acceptance, re-run all claims); the Linux Docker Engine run is PRC-A-13.
- [ ] PRC-E-08 (PC) Clean-checkout `docker-p2p` runs on Ubuntu and macOS (macOS also needs HW, PRC-A-20); Actions minutes are PRC-A-25.
- [x] PRC-E-09 (BUILD) Script that fails a run when a required test was skipped or not found (reads the `--report` JSON and `HistoryTest` verdicts); wiring it into CI is PRC-A-25. Built 2026-12-12: `scripts/check_required_tests.py`, `scripts/test_check_required_tests.py`, [docs](../commands/check-required-tests.md); `python3 -I scripts/test_check_required_tests.py` 24 passed ([run](../../HistoryTest/runs/2026-12-12_135512Z_skip-gate_9654735/RUN.md)). Reads p2p.py report JSON, go test -json, JUnit XML, generic JSON and HistoryTest manifests; CI wiring stays PRC-A-25.
- [x] PRC-E-10 (BUILD) One test that checks the same health/status fields on all five nodes and the gateway (row: stable health/status schema). Built 2026-12-12: `scripts/test_status_schema.py` (9 tests passed, [run](../../HistoryTest/runs/2026-12-12_135512Z_status-schema_9654735/RUN.md), [docs](../commands/test-status-schema.md)). STATIC source-level check of the five nodes, NODE-SPEC section 9, the Go gateway `/health` and its SPEC; no live node or gateway was started, so values are not checked.
- [x] PRC-E-11 (BUILD) Node JSON logs carry event id, peer id, job id, stage id, model digest and timings (today: ts, level, msg only, PRC-B-17/B-18). Built 2026-12-12: Go node `internal/node/joblog.go` + `cmd/p2pnode/main.go`, Python `p2pnode/{logjson,joblog,node}.py`; tests `TestJobLogJSONFields`, `JobFieldsTest`; go test and unittest ok. Rust and TypeScript logjson not extended.
- [x] PRC-E-12 (BUILD) Compile and run the llama.cpp-gated parts of `verified_model` (`gguf_inference.cpp`, `ggml_stage.cpp`) in an environment that can fetch llama.cpp (PRC-D-06). Built 2026-12-15: llama.cpp pinned to commit `8642541b255bfb5dc39cd351a178be09013a55d6` (sha256 `1688a167a8edd9499cdd0c19b8bd044f0fa184b466981977bbf2222d884953a4`, verified against `P2PGPU_LLAMA_SHA256`), fetched to `/tmp/llama-commit`; MSVC/VS18 fails on `llama-chat.cpp` (C2664 `const char8_t[N]`→`const char*`, C2088/C2280 `std::stringstream`/`char8_t*` `operator<<`, 15 errors); MinGW-w64 GCC 16.2.0 + Ninja succeeds: `cmake -S P2P-AI-Distributed/CPP -B /tmp/b-p2pgpu-mingw -G Ninja -DP2PGPU_WITH_LLAMA=ON -DP2PGPU_LLAMA_SOURCE_DIR=/tmp/llama-commit -DP2PGPU_FETCH_DEPS=ON -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=g++ -DCMAKE_C_COMPILER=gcc`, 652 targets, 0 errors; full ctest 15/15 pass (115.96s); real-model smoke (`test_inference.exe` + `P2PGPU_TEST_MODEL=Qwen2.5-0.5B-Instruct q4_0` 428 MB + `P2PGPU_TEST_MODEL_SHA256`): `SMOKE backend=cpu device=cpu arch=qwen2 prompt_tokens=5 generated=16, 61 passed 0 failed`; `infer_cli.exe`: deterministic correct output, wrong sha256 rejected (ChecksumMismatch, exit 1), truncated model rejected (PayloadTooLarge, exit 1), directory path rejected (InvalidArgument, exit 1), invalid backend rejected (exit 2). Evidence: this run folder `HistoryTest/runs/2026-12-15_190000Z_cpp-distributed-llamagated_0000000` (kept append-only with `INVALID.md` — no manifest, logs in `logs/`, see `NOTES.md`; superseded by the canonical record in `nexus-engine` `HistoryTest/runs/2026-12-16_004415Z_cpp-distributed_52a2fe4`).
- [ ] PRC-E-13 (PC) Compile and run the Windows branch of `verified_model.cpp` (PRC-D-06).
- [x] PRC-E-14 (BUILD) Archive the PRC-A-22 gateway test runs (`TestPlacementFiltersByTrust`, `TestExpiredLeaseIsReplaced`, `TestReplacementWaitsForEligiblePeer`) in `HistoryTest/` with `scripts/history_test.py`. Built 2026-12-15: all three pass on this tree (`go test ./internal/gateway -run ...` -> ok, 0.232s); archived as 2026-12-15_215553Z_gateway_52a2fe4 (verdict pass, 3 passed / 0 failed / 0 skipped, commit 52a2fe413) via `history_test.py run --area gateway --kind unit`. `history_test.py verify`: the new run checks out clean.
- [ ] PRC-E-15 (PC) Real-fleet run of automatic stage placement and lease re-placement (PRC-C-11b is the two-stage run).
- [x] PRC-E-16 (BUILD) Caller-initiated cancel on `StageHead` (a cancel request checked between steps that sends the sealed Cancel), plus loopback tests in `test_sharded.cpp` for mid-generation cancel with slot release and for either peer dropping the connection (bounded cleanup). Needs a build with dependencies. Keeps `TODO.md` Cancellation and the NEXT_TODO cancellation row open. Built 2026-12-12: `stage_protocol.hpp/.cpp` (`StageHeadConfig::cancel_requested`, `StageGeneration::cancelled`, checked before every step, sealed Cancel), tests in `runtime/tests/test_sharded.cpp` (mid-generation cancel with slot release and reuse, cancel before the first step, forged Cancel, head dropped, head stalled, tail dropped); `cmake -S P2P-AI-Distributed/CPP -B /tmp/b-rel -DCMAKE_BUILD_TYPE=Release -DP2PGPU_FETCH_DEPS=OFF -DCMAKE_PREFIX_PATH=/tmp/shim`, build, `ctest` 21/21 passed (`test_sharded` 181/181, [run](../../HistoryTest/runs/2026-12-12_141005Z_cpp-distributed_0000000)). `TODO.md` Cancellation closed; the NEXT_TODO cancellation row still needs a run of the binary with a real model (head watcher and signals need llama.cpp).
- [x] PRC-E-17 (BUILD) Chaos modes for `load-soak.sh --chaos`: Docker daemon restart, disk full, memory exhaustion (then a PC run). Keeps the chaos row open. Built 2026-12-12: `scripts/load-soak.sh` (`--chaos daemon|disk|memory`, `--allow-*` opt-ins, bounds, `--dry-run`, throwaway-project check), `deploy/compose.chaos-disk.yml`, `scripts/test_load_soak_chaos.py`; `python3 -I scripts/test_load_soak_chaos.py` 11/11 OK with docker faked; [command](../commands/load-test.md#destructive-chaos-modes). NOT run live: PRC-H-09. [run](../../HistoryTest/runs/2026-12-12_160443Z_scripts_af72936/RUN.md) (the earlier run 2026-12-12_160316Z is invalid)
- [ ] PRC-E-18 (OWNER) Live GHCR publish and verify.
- [x] PRC-E-19 (BUILD) SLSA provenance and multi-arch images in the release workflow (running it in CI is PRC-A-25). Built 2026-12-12: `.github/workflows/release.yml` (tag-triggered; buildx amd64+arm64 for gateway, node-go, egress, web; BuildKit SBOM+provenance; `generator_container_slsa3.yml@v2.1.0` per digest). docker/* and artifact actions pinned by SHA from `git ls-remote`; the SLSA generator is by tag because its verifier requires that. YAML parses; NOT run and no actionlint available (live run: PRC-E-18, PRC-A-25).
- [ ] PRC-E-20 (OWNER) Decide on `buffers` 0.1.1 and on a CLA or DCO.
- [ ] PRC-E-21 (OWNER) Operator-completed abuse policy and incident-response policy (templates exist).
- [ ] PRC-E-22 (PC) Two-replica credits ledger run on a real Redis (PRC-B-32 was tested with miniredis only).
- [ ] PRC-E-23 (PC) Linux Docker Engine host run of `docker-p2p` with real Ollama for A7 and A9 (all five node images; PRC-A-13 covers the network checks).
- [ ] PRC-E-24 (PC) Measure `GATEWAY_ROUTE_SNAPSHOT` on the PC, then decide whether it becomes the default (R-2 is built, off by default).
- [x] PRC-E-25 (BUILD) Per-row audit of `docs/REQUIREMENTS_TRACEABILITY.md` against Go source, tests and evidence (rows: audit every package and route; update the traceability matrix). Built 2026-12-12: `scripts/audit_traceability.py`, `scripts/test_audit_traceability.py`, generated `docs/audits/traceability-audit-2026-12-12.md`; `python3 -I scripts/test_audit_traceability.py` 11/11 OK; run: 54 rows, 101 refs, 8 broken at first (removed Python/Rust gateway files), fixed in the matrix (pass 4), now 0. Existence check only; semantic gaps are PRC-H-07, PRC-H-08. [command](../commands/audit-traceability.md); [run](../../HistoryTest/runs/2026-12-12_160443Z_scripts_af72936/RUN.md).
- [x] PRC-E-26 (BUILD) Cross-node running-job failover (a job running on a node that dies continues elsewhere), then cross-node recovery tests for the file-to-artifact workflow. Built 2026-12-12: `internal/gateway/job_failover.go` (+ hooks in `server.go`, `node_attach.go`, `metrics.go`, `config.go`), opt-in `GATEWAY_JOB_FAILOVER` (default off), max 1-2 moves, same-or-higher trust and same digest, re-run from scratch when nothing was sent, a stream with text ends with `job_moved_restart_required` (no resume, by design); tests `job_failover_test.go` and `job_failover_artifacts_test.go` (httptest fake nodes: node dies mid-job, job finishes on the other, artifact registered once); `go test ./internal/gateway -run 'JobFailover|JobMover'` pass, full `go test ./...` pass ([run](../../HistoryTest/runs/2026-12-12_144829Z_gateway_07e2b10/RUN.md)); [feature](../features/job-failover.md), [config](../configuration/gateway-job-failover.md).
- [ ] PRC-E-27 (PC) Real two-node kill test of running-job failover: two real nodes on two machines, kill the node running a job (process kill and network cut), check the job finishes once on the other node and the artifact exists once (`GATEWAY_JOB_FAILOVER=on`).

## Rows closed in `NEXT_TODO.md` (14)

| Row (start of text) | Why it is closed | Remaining |
|---|---|---|
| Complete durable state, Redis multi-replica ... | Replicas Phase 2 built (PRC-A-06, PRC-B-01, PRC-B-16) | PRC-E-03 |
| Complete CapabilityAgent and ResourceMonitor | probes and parsers exist in `internal/node/gpu.go`, `mem.go` with tests; only real-hardware runs are missing | PRC-E-04, E-05, E-06 |
| Docker acceptance on Linux Docker Engine and Windows 11 ... | Windows runs archived; the rest are live runs | PRC-A-13, PRC-E-07 |
| Re-run all claims against the current branch | snapshots archived; the rest are live runs | PRC-A-13, A-20, E-07 |
| GitHub Actions invokes the same ... runner | `ci-cd.yml` calls `docker-p2p`; Actions minutes and clean checkouts remain | PRC-A-25, PRC-E-08 |
| Add `--keep`, `--logs`, `--model`, `--backend cpu\|gpu`, `--no-pull`, `--report` | all six options exist and are documented; `--backend gpu` built in this pass | PRC-E-01, E-02 |
| Verify model SHA-256 at each worker before loading | same-file hash and load built (PRC-D-06) | PRC-E-12, E-13 |
| Define the gateway control API ... | plans, trust-filtered placement, journal and lease re-placement built (PRC-A-22, PRC-B-21) | PRC-E-14, E-15, PRC-C-11b |
| Complete dependency/license review, SBOM ... | review, SBOMs, cosign-verified scanner, offline checksums done | PRC-E-18, E-19, E-20 |
| Complete public network abuse policy ... | MFA binding and shared ledger built (PRC-B-31, B-32) | PRC-E-21, E-22 |
| A7 Docker integration on Windows and Linux | Windows passed (201/0 and more) | PRC-E-23 |
| A9 each node language against real Ollama | containerized passed on Windows | PRC-E-23 |
| Node hot path first (queue 11-13) | ctx buckets (A2, D32) built 2026-12-07 ([CHANGELOG](../CHANGELOG.md)) | PRC-B-46 |
| BenchmarkRank1024, registry facade (R-1), routing snapshot (R-2) | R-1 complete and R-2 built 2026-12-08, run `2026-12-08_045915Z_gateway_b7c5a42` | PRC-E-24 |

## Rows still `[~]` (core code missing)

- Project/session APIs and durable workspace manifests ... failover: cross-node running-job failover built (PRC-E-26, in-process fake nodes); the real two-node kill test is PRC-E-27.
- End-to-end file-to-artifact workflow tests ...: cross-node recovery tested with fake nodes (PRC-E-26); the real two-node run is PRC-E-27.
- Audit every package and route ... and Update the requirements traceability matrix: per-row audit not written (PRC-E-25).
- Establish a shared result format and fail CI if a required test is skipped: no skip gate exists (PRC-E-09).
- Standardize structured, redacted logs and stable health/status schema: no cross-language status test (PRC-E-10).
- Structured JSON logs with event IDs, peer IDs, job IDs ...: those fields are not in the logs (PRC-E-11).
- Implement session cancellation and bounded cleanup (and C++ `TODO.md` Cancellation): no caller-cancel API or network test (PRC-E-16).
- Next: AMD ROCm/HIP, then Vulkan, then Metal: ROCm and Metal need real hardware (PRC-A-10, PRC-D-05).
- Chaos tests: daemon restart, disk and memory chaos not built (PRC-E-17).
