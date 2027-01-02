# Partial-row closure and residual tracker, part C (2026-12-12)

Method and meaning of "closed": see the engine repo's partial-row closure page. A row is marked done only when the
work the row itself describes is built and evidenced; every missing piece is its own unchecked item here
(counted by the census as an open checkbox). Kinds: **PC** = owner's Windows PC or a real live run; **BUILD** = code
not written; **HW** = hardware the project lacks; **OWNER** = owner decision. Ids are stable.

Files covered: `docs/REQUIREMENTS_TRACEABILITY.md`, `docs/roadmap/OWNER-GOALS-2026-12-05.md`,
`docs/restructure/NEXUS-NODES-RESTRUCTURE.md`, `docs/brainstorm/01-runtime-math-and-throughput.md`,
`docs/brainstorm/04-nexus-integration-and-engine-routing.md`. No code was written for this page; evidence cited is
the code and tests already in the repo.

## REQUIREMENTS_TRACEABILITY.md (closed rows)

- [x] PRC-C-01 (PC) R-002: run the Go gateway with native TLS (`certreload.go`, TLS >= 1.2) in a recorded end-to-end run. (The Rust gateway gap is moot: gateway removed by ADR-031.) Passed on the owner's PC 2026-12-12: 13/13 at 8768397fd, run HistoryTest/runs/2026-12-12_135031Z_gateway_8768397 (mock model, loopback, one machine; two-machine/WAN stays PRC-A-12/PRC-B-53). Finding fixed: the Go node now logs why it refuses a gateway certificate (tls_reject_log.go).
- [ ] PRC-C-02 (HW) R-005: exercise `GATEWAY_APEX_CLUSTER_MIN_VRAM_GB` (config.go `APEX_MIN_VRAM_GB`) with a real fleet of 64 GB or more.
- [x] PRC-C-03 (BUILD) R-006: dedicated CPU inference backend (today CPU peers run Ollama on CPU; not required by the row). Done 2026-12-26: the C++ stage engine serves a real model on a CPU-only machine without Ollama, through the gateway and `p2pshard` (`HistoryTest/runs/2026-12-26_135343Z_split-sessions_bec0678`). Also on main (2027-01-01), a separate library that nothing calls: Progress 2027-01-01: library/contract done in `P2P-AI-Gateways/Go/internal/cpuroute` (capability & admission planner enforcing `CCR-1` >=1 reserved core, `FLM-05` >=1 GiB free RAM, and explicit `ollama-cpu` vs `native-cpu` lane separation with `NativeParityVerified` gating). Remaining `(PC)/(HW)`: the dedicated `native-cpu` inference engine itself lives in `nexus-engine`, plus cross-repo parity check and live gateway wiring.
- [x] PRC-C-04 (PC) R-010: recorded run of a node against a TLS gateway with the pin / CA file on the owner's PC. Passed on the owner's PC 2026-12-12: 13/13 at 8768397fd, run HistoryTest/runs/2026-12-12_135031Z_gateway_8768397 (mock model, loopback, one machine; two-machine/WAN stays PRC-A-12/PRC-B-53). Finding fixed: the Go node now logs why it refuses a gateway certificate (tls_reject_log.go).
- [x] PRC-C-05 (PC) R-016: record a latency baseline from the Stage 0 metrics (`/metrics`, [gateway-metrics](../features/gateway-metrics.md)) on real hardware. **Passed on the PC 2026-12-12**, run `HistoryTest/runs/2026-12-12_182638Z_latency_72e270e`: native gateway + Go node + Ollama 0.40.22, Qwen2.5 0.5B Q4_K_M on CPU; first token p50 0.051 s / p95 0.061 s, full answer p50 0.218 s / p95 0.322 s. Same session gateway x Go node matrix 17/18 (run 182647Z_gateway_72e270e); the one fail was the e2e_check cap check reading only the second request, fixed 2026-12-12 (either request may be 429). A live matrix rerun stays on the PC list.
- [ ] PRC-C-06 (OWNER) R-036: the reference demo site was unreadable; owner to confirm the `/support` page is acceptable or supply the reference.
- [x] PRC-C-07 (BUILD) R-050: route a plan-signed (`POST /v1/admin/plans`) job through routing, not only the head driver test path (ties to R-007).
  Built 2026-12-12: `internal/gateway/head_driver.go`, `head_driver_test.go` (fake head-driver helper process), edits in `config.go`, `server.go`; feature page `features/gateway-head-driver.md`. `go test ./internal/gateway -run 'TestHeadDriver|TestHeadHelper'` PASS (7 tests: success, crash/restart cap, crash at start, ERR answer, tampered/unsigned/expired plans, trust mismatch, config); full `go test ./...` in P2P-AI-Gateways/Go PASS. Chat routing via `Gateway.infer` hook (`serveChat`) and `POST /v1/admin/head-driver/plans`; the HTTP hook is covered by build and the full suite, the driver by the unit tests. Real two-stage run still open: PRC-C-11b.
- [x] PRC-C-11b (PC) R-007/R-050: real two-stage run through the gateway-started head driver (`GATEWAY_HEAD_DRIVER=on`, real model, signed plan approved, chat answered) on the owner's PC, recorded in HistoryTest. **Passed on the PC 2026-12-12**, run `2026-12-12_225256Z_head-driver_089816a` (PC pass archive `pc-pass-runs-2026-12-12e.zip`): 19/19: one host, 2 containers, CPU, Qwen2.5-0.5B Q4_0, head started by the gateway; coherent answer, engine `distributed`; single-use plan, `plan_unsigned`, 403 `plan_trust_mismatch`; head killed mid-answer -> 502 `head_driver_crashed`, restarts stop at the cap with 503 `head_driver_unavailable` and serve again after the cool-down; no prompts or keys in logs. The tail log names the plan's session id; the head's start line maps plan_id to that session_id (criterion reworded). Two-machine run stays PRC-A-07/PRC-E-15.
- [ ] PRC-C-08 (PC) R-051: run the mTLS two-stage head and worker on Windows (today POSIX only, skipped on MinGW) and on two machines.
- [ ] PRC-C-09 (PC) R-055: Docker run on Linux Docker Engine plus a current green CI run recorded.
- [ ] PRC-C-10 (PC) R-055: real browser (Playwright) run through the P2P route.
- [x] PRC-C-11 (BUILD) R-055: node-execution attribution and stable error-code assertions in the P2P smoke.
  Built 2026-12-12: deploy/smoke.py: attribution_checks (X-P2P-Job-Id, admin GET /v1/jobs/{id} `schedule.node` must equal the attached node, owner view names no node, unknown model is 404 `model_not_found`) and a stable-code check in the provider-outage path (`no_capacity` or `upstream_error`). `ast.parse` OK; the smoke itself was NOT run (needs the Docker stack). Docker run stays under PRC-C-09.
- [x] PRC-C-12 (BUILD) R-056: verify scanner signatures with cosign in CI.
  Built 2026-12-12: nothing new this pass: cosign verification already exists in scripts/ci-install-scanners.sh (trivy archive's Sigstore bundle checked against trivy's release-workflow identity for the pinned tag, cosign itself hash-pinned; since 2026-11-23, wired in .github/workflows/ci-cd.yml). gitleaks publishes no signature, so it stays hash-pinned (accepted risk, docs/features/ci-security-scanning.md). Script not run here.
- [x] PRC-C-12b First green GitHub Actions run with the cosign step. Closed 2026-12-26: the step "Install trivy", where `scripts/ci-install-scanners.sh` checks the signature with cosign, passed in three jobs of [run 51941691355](https://github.com/Shatoshinakamoto/nexus-p2p-network/actions/runs/51941691355) of 2026-12-26 on `main` (f66277201).

## OWNER-GOALS-2026-12-05.md (closed rows)

- [ ] PRC-C-13 (PC) G-07: real-gateway run of the NEXUS-native lane advert on the owner's PC (NR-8). NEXUS-native parity with Ollama (brainstorm 04) is a separate open gate.
- [ ] PRC-C-14 (PC) G-09: dual-engine slot-split tuning run (NR-7, `engine_ledger.go`, `orchestrator_slots.go`) on the owner's PC.
- [ ] PRC-C-15 (PC) G-10: auto-cluster join/leave run with real volunteers (`autocluster.go`, NR-4/NR-6).
- [ ] PRC-C-16 (PC) G-13: live foreman run with a real tools node (NR-10, `foreman.go`).

## brainstorm/01 (closed row)

- [x] PRC-C-17 (BUILD) WIP limits: the "per-node rate" limit named in the row is a limit on request rate, not on slots; confirm it exists or write it (slot caps and `JobLimit` exist in `shared_relay.go`, `orchestrator_slots.go`).
  Built 2026-12-12: confirmed, no new code. Per-node request rate limit exists: `RateLimiter` in P2P-AI-Nodes/Go/internal/node (config `rate_limit_per_min`, default 60, reported in capabilities limits). `go test ./internal/node -run 'TestRateLimiter|TestLimits|TestLabBrokerRateLimit'` PASS.

## Left partial (not actually built here, or built elsewhere and unverifiable from this repo)

- REQUIREMENTS_TRACEABILITY: R-001 (no macOS/Linux packages), R-007 (sharded inference not bridged), R-011 (no file splitting in gateways), R-012 (no check against the original prompt), R-015 (no ETA validation), R-017 (CLA/DCO policy and `buffers` finding undone), R-018 and R-040 (file path absent), R-053 (no HELLO/CHALLENGE or version negotiation), R-063 (legacy `p2p-ai-model-network/{protocol,cli,database}` remain), R-066 (no macOS/Linux packages), R-067 (no native GPU backends; GPU work parked).
- OWNER-GOALS: G-01..G-06, G-08, G-11, G-14 (shared boards between Dev-Orchestrators unwired), G-16 (studio UI lives in the private repo, unverified here), G-17, G-24 (C2/C4 open), G-25, G-26, G-27: the goal itself is not delivered; the work is design-only, in another repo, or owned by another thread.
- NEXUS-NODES-RESTRUCTURE rows 11, 12, 13: still only designed (NR-13 not built; row 12 waits on the owner and the IDE; `p2p.py dev up` does not exist).
- brainstorm/01 "Jidoka": the verifier that stops the line is not built.
- brainstorm/04 `nexus-native`: prototype, no model has passed the parity gate.
