# Open roadmap rows, one line each

Generated from `nexus-p2p-network` at `3c489751c` for [BUILD-GUIDE.md](BUILD-GUIDE.md). This page copies states; it does not change them.
It has no check boxes on purpose, so the roadmap counts do not move. Text is cut short: **read the source line before you start.**

**Lane** is a guess from keywords. Build = write code. Connect = the library exists, nothing uses it. Measure = run the study first, build only on a measured gain. Machine = needs the owner's PC or other hardware. Owner = needs a decision; do not build.

Total: 327 rows. Build 146, Machine 142, Measure 11, Owner 28.

## [NEXT_TODO.md](../../NEXT_TODO.md) (35)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L149 | 149 | Machine | MULTI-HOST run (gateway and node on different machines, TLS on the node port). | open |
| L192 | 192 | Machine | Windows CPU utilization: fixed 2026-11-08 (NODE-SPEC 8.1). Still open: real GPU vendor paths beyond mocked detection need… | open |
| L337 | 337 | Machine | Add hardware capability reporting for NVIDIA, AMD, Intel and Apple with real hardware tests; keep mocked detection tests clearly… | open |
| L373 | 373 | Build | Two Linux machines on a controlled LAN; one head worker and one tail worker; real model too large for the configured per-worker… | open |
| L374 | 374 | Build | Install model file on both machines; verify identical SHA-256; load only assigned stage tensors on each machine. | open |
| L375 | 375 | Build | Establish mutual TLS 1.3 with CA validation, client certificates, certificate-to-peer-ID binding, revocation/rotation and no… | open |
| L376 | 376 | Build | Gateway signs the execution plan; both workers independently reject tampered/expired/replayed/unauthorized plans. | open |
| L377 | 377 | Build | Head sends activation tensors directly to tail; tail returns token IDs directly to head; gateway carries no activation bytes. | open |
| L378 | 378 | Build | Compare output tokens with the single-machine baseline; record acceptable numeric/output tolerance and exact… | open |
| L379 | 379 | Build | Kill head, tail, gateway and network links separately; prove cancellation, lease expiry, no stale execution and safe… | open |
| L380 | 380 | Machine | Only after CPU/LAN proof, run Linux + NVIDIA CUDA with one GPU per physical machine; record nvidia-smi, driver/CUDA versions,… | open |
| L381 | 381 | Build | Add a third peer and validate 3+ pipeline stages before attempting tensor parallelism. | open |
| L382 | 382 | Measure | Publish raw benchmark data and limitations; do not claim WAN viability without measurements. | open |
| L387 | 387 | Build | First backend: Linux NVIDIA CUDA; prove a single stage matches CPU/reference output and respects memory budgets. | open |
| L388 | 388 | Machine | Next: AMD ROCm/HIP on real AMD hardware; then Vulkan; then Apple Metal. *(Vulkan verified on real AMD RX 7900 XT + RX 580 in… | partial |
| L392 | 392 | Measure | Benchmark quantization, activation dtype, compression, batch size and KV-cache strategies. | open |
| L397 | 397 | Build | Checkpoint and restart semantics; stage replacement and session migration. | open |
| L398 | 398 | Build | Multi-session worker scheduling with fair queueing and isolation. | open |
| L399 | 399 | Build | Adaptive compression negotiation (gzip baseline; zstd/lz4 where both peers advertise support). | open |
| L400 | 400 | Build | WAN-aware scheduling based on measured bandwidth, RTT, jitter and loss; reject impractical placements. | open |
| L401 | 401 | Machine | Benchmark 2, 3, 4+ peers; compare single-machine, multi-GPU same-host, LAN and WAN. | open |
| L402 | 402 | Build | Evaluate tensor parallel collectives (all-reduce/all-gather/reduce-scatter) only after pipeline parallelism is correct and… | open |
| L413 | 413 | Machine | Soak tests: 24h minimum initially; memory/FD/queue/replay-cache/lease growth and reconnect cycles. *(Two 24 h soak attempts on… | open |
| L414 | 414 | Build | Chaos tests: kill containers, restart Docker daemon, drop packets, delay/reorder traffic, fill disk, exhaust memory and rotate… | partial |
| L422 | 422 | Build | Complete production readiness checklist before public exposure. *(Releases remain paused by maintainer per… | open |
| L520 | 520 | Build | Maintainer decision on proposed ADR-040 to ADR-045 (docs/DECISIONS.md). | open |
| L521 | 521 | Build | Experiment queue priorities 1-3 first: exact KV accounting (D2), slot sweep (D1), `eta` probe (D6). | open |
| L522 | 522 | Machine | Remaining queue items: D9, D14, D17, D22, D19, EV-1 offline evals/simulations done (PR #781 + `pass5_eval_test.go`, 2026-12-25);… | partial |
| RS-1 | 524 | Build | (public) then RS-2 (private: `cmd/master-gateway` + admin frontend skeleton); history and secrets scan (RS-5) before the public… | open |
| L530 | 530 | Build | Maintainer decision on proposed ADR-048 to ADR-051. | open |
| L532 | 532 | Machine | `q8_0` KV with exact accounting on the PC (D36, queue 14). | open |
| L540 | 540 | Build | Maintainer decision on proposed ADR-052 and ADR-053. | open |
| RS-5 | 543 | Build | remove the mirror of the private repository and the zip before going public. | open |
| L550 | 550 | Machine | A1 live run PC → VPS gateway (queue row 24). | open |
| ADR-056 | 562 | Build | P3 remaining: IDE client detection extension beyond I8b and detection agreement experiment (queue row 25). | open |

## [P2P-AI-Distributed/CPP/docs/TODO.md](../../P2P-AI-Distributed/CPP/docs/TODO.md) (2)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L49 | 49 | Owner | Open: benchmark 1 GPU vs 2 GPU; the two-machine run (S4, deferred by the maintainer); ROCm/CUDA stage builds | open |
| L60 | 60 | Machine | 2 machines, 1 GPU each; model too big for either GPU; stages load; activations transfer; KV local; | open |

## [docs/MASTER-TODO.md](../MASTER-TODO.md) (37)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L87 | 87 | Machine | Two-host test: node on one machine, gateway on another, over TLS with a real certificate. Plan:… | partial |
| L88 | 88 | Build | `scripts/peer-node-tls-test.sh` with the Dockerfile-built images on a Linux machine with normal network access (the 2026-11-08… | open |
| L94 | 94 | Machine | Hardware attestation (signed GPU reports or similar), so approved limits are not only an operator's judgment.… | open |
| L105 | 105 | Build | Same Docker run on Linux Docker Engine, and on a clean checkout on Windows and Linux. (NEXT_TODO P0.4, A7) | open |
| L130 | 130 | Build | ETA accuracy check; quality check of tier output against the original prompt. (REQUIREMENTS R-012, R-015) | open |
| L131 | 131 | Build | Per-peer compression negotiation; zstd and lz4 outside the C++ runtime; adaptive compression. (REQUIREMENTS R-042;… | open |
| L132 | 132 | Build | Separately sandboxed gateway tool executor (design only). (REQUIREMENTS R-023) Design delivered 2026-12-15:… | open |
| L165 | 165 | Machine | Real GPU tests for AMD, Intel and Apple (mocked today); `amd-smi` and DXGI detection. (NODE-SPEC section 8; REQUIREMENTS R-067) | open |
| L167 | 167 | Build | Remove the Node Manager and the three deprecated Compose stacks in the release after 2026-11-17 (about 150 references: release… | open |
| L184 | 184 | Build | Exercise the apex cluster with a real 64 GB+ fleet. (REQUIREMENTS R-005) | open |
| L208 | 208 | Build | CLA or DCO policy for contributors; decide on `buffers` 0.1.1 (see the licence policy's open findings). (REQUIREMENTS R-017) | open |
| L213 | 213 | Build | Run `release.py publish` / `verify --images` against a real registry (GHCR) once. (The maintainer's `cosign.pub` is committed as… | open |
| L214 | 214 | Build | SLSA provenance attestation and multi-arch release images. | open |
| L215 | 215 | Build | Run gitleaks and dependency scans after each dependency change. (previous MASTER-TODO P3) | open |
| L227 | 227 | Machine | Two-machine CPU test over a LAN, then two machines with one NVIDIA GPU each. (NEXT_TODO P3.3; runtime TODO definition of done) | open |
| L228 | 228 | Machine | GPU backends: CUDA, then ROCm/HIP, Vulkan, Metal; evaluate llama.cpp/ggml kernels. (NEXT_TODO P3.4; REQUIREMENTS R-067) | open |
| L229 | 229 | Build | Later milestones: 3+ stages, tensor parallelism, faster transport (QUIC, RDMA), checkpoints and session migration. (ROADMAP M2-M6) | open |
| L238 | 238 | Build | Phase 2 follow-ups: ~~probe jobs~~ (done for sandbox runners 2026-11-08, features/probe-jobs.md); ~~signed image manifests that… | open |
| L240 | 240 | Build | Phase 3 follow-ups: ~~a download button in the web app~~ (done 2026-11-10, features/web-results.md); ~~`run_job` in the Python,… | open |
| L256 | 256 | Build | Full production-readiness checklist passed. (production-readiness.md) | open |
| L332 | 332 | Build | Maintainer review: accept, change or reject ADR-040 (Auto/UMD), ADR-041 (NEXUS engine classes and routing), ADR-042… | open |
| L333 | 333 | Build | D23 / D24 (page 09): `p2pai chat` on a 50-file repo vs the IDE loop on one seeded bug, then the `--json` exit-code check for CI. | open |
| L334 | 334 | Build | D25 / D26 (page 10): the reserved develop tab, then one project → plan → run showing one run id across Chat, Plan, Build and… | open |
| L335 | 335 | Build | D27 / D28 (page 11): one question with three real sources, a second person checking every quote, then the terms `allowed` /… | open |
| ADR-054 | 338 | Build | follow-ups: nexus-engine U1 (`limits` in the handshake), U2 (handshake outside the concurrency cap), U3 (`verify_p2p_advert`… | open |
| L340 | 340 | Machine | D1 / RT-1: `cpu_bench.py --parallel` sweep 1..8 on the PC before changing `OLLAMA_NUM_PARALLEL=2` in `setup.sh`. | open |
| L341 | 341 | Machine | D6 / ADR-040: `eta` probe with three engines on the PC; predicted vs measured within ±20 %. | open |
| L356 | 356 | Build | Maintainer review of ADR-048 (streaming and ctx hygiene), ADR-049 (bandwidth-normalised score, tier spill), ADR-050 (prefix… | open |
| L364 | 364 | Measure | D36: `q8_0` KV with D2 accounting where the parity set holds; rotated 3.5-bit KV in NEXUS as a research target. | open |
| EV-5 | 366 | Measure | , EV-6: offline mutation-only EP for routing FSMs; opt-in merge-recipe evaluation (research targets, proposals only). | open |
| L374 | 374 | Build | Maintainer review of ADR-052 (climb from per-class best start) and ADR-053 (evict or refuse, never clear). | open |
| RS-5 | 379 | Build | hard gate: remove the folder with the mirror of the private repository and the uploaded zip of the private master repository and… | open |
| L387 | 387 | Machine | A1 live: the PC node against a remote VPS gateway, ≥ 95 % of local decode (queue row 24). | open |
| L391 | 391 | Measure | D44, D48, D49, D50, D51 after the measurements they name; D45, D46 are research targets. | open |
| L398 | 398 | Build | Maintainer review of every model license entry (`MODELS`; re-read the "family rule" rows). | open |
| L403 | 403 | Measure | P3 remaining (IDE / research): IDE client project detection extension beyond I8b and cross-method detection agreement experiment… | open |
| L405 | 405 | Measure | P5 (research): training-data provenance and an output snippet check. | open |

## [docs/REQUIREMENTS_TRACEABILITY.md](../REQUIREMENTS_TRACEABILITY.md) (4)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| R-008 | 27 | Machine | Ollama fork with virtual-GPU adapter / — | unmarked |
| R-023 | 46 | Build | Later: separately secured gateway tool executor / B | partial |
| R-042 | 67 | Build | Per-peer compression negotiation / A/B | partial |
| R-067 | 92 | Machine | Native GPU backends (CUDA/ROCm/Vulkan/Metal) / A | partial |

## [docs/architecture.md](../architecture.md) (2)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L174 | 174 | Build | `internal/attach` / `node_attach`, heartbeats, streams | open |
| L207 | 207 | Build | `map_reduce` / Shard context across workers; synthesize on apex peer | partial |

## [docs/brainstorm/01-runtime-math-and-throughput.md](../brainstorm/01-runtime-math-and-throughput.md) (7)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L266 | 266 | Build | Moving line: work flows past fixed stations / Pipeline parallelism: layer stages on different GPUs (C++ runtime, NEXUS cube… | unmarked |
| L267 | 267 | Build | Line balancing: equal time per station / Choose the layer split by *measured* stage time, not memory alone. See the table below. | open |
| L268 | 268 | Build | Takt time: pace = slowest station / Pipelined throughput = 1 / max(stage time) | unmarked |
| L269 | 269 | Build | Small batches through the line / Microbatches cut the GPipe bubble `(p−1)/(m+p−1)`: 2 stages lose 50 % at m = 1, 20 % at m = 4,… | open |
| L270 | 270 | Build | Interchangeable parts / One descriptor per model (UMD in 02), so any engine on any node can take the job | open |
| L271 | 271 | Build | Kanban / pull / Nodes *pull* work: they call out and get jobs in the heartbeat answer (architecture since ADR-001) | unmarked |
| L274 | 274 | Build | Andon cord / Any node can raise "busy" without penalty: `Outcome.Busy` is not a fault (`scheduler.go` comment, load test… | unmarked |

## [docs/brainstorm/04-nexus-integration-and-engine-routing.md](../brainstorm/04-nexus-integration-and-engine-routing.md) (4)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L19 | 19 | Build | ollama ("bruteforce") / Plain Ollama / llama.cpp, dense quantized weights / One copy per model | unmarked |
| L20 | 20 | Build | nexus-proxy / NEXUS Track 1 on `:11435` in front of the same Ollama: ToolCards, Airlock, packer, MPI restart mode / No extra… | unmarked |
| L21 | 21 | Build | nexus-native / NEXUS runtime on `:11436`: its own forward pass, ternary kernels, Mamba/Jamba hybrids, Gated DeltaNet, cube… | partial |
| L22 | 22 | Build | nexus-swarm / Many small slices over peers (E10) / Slices only | open |

## [docs/brainstorm/07-tool-only-nodes-and-sync.md](../brainstorm/07-tool-only-nodes-and-sync.md) (3)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L18 | 18 | Build | Node roles `models`, `tools`, `both`; `GATEWAY_TOOL_HOST=gateway / any`; built-in tools node inside the gateway… | unmarked |
| L19 | 19 | Build | "The model host never holds caller rights and tool calls never go below the run's trust level" | unmarked |
| L21 | 21 | Build | Dev-Orchestrator role (`GATEWAY_ROLE=dev-orchestrator`), 4–8 upstreams per node | unmarked |

## [docs/brainstorm/13-barebone-sandboxed-node.md](../brainstorm/13-barebone-sandboxed-node.md) (3)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L40 | 40 | Build | IDE runner picker that offers the codex backends / `codex-windows-sandbox.md` | open |
| L41 | 41 | Build | TandemForge host runner behind the helper / `codex-windows-sandbox.md` | open |
| L45 | 45 | Build | Tools-node role and `GATEWAY_TOOL_HOST=gateway / any` | unmarked |

## [docs/brainstorm/Brainstormed.md](../brainstorm/Brainstormed.md) (24)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L240 | 240 | Build | 1 / D2: node-reported `kv_bytes_per_token` used by the gateway / Placements that fit are no longer refused; no out-of-memory in… | open |
| L241 | 241 | Machine | 2 / D1: `cpu_bench.py --parallel` sweep 1..8 on the PC / Aggregate within 50–80 % of the roofline table; per-stream ≥ 15 tok/s | open |
| L242 | 242 | Machine | 3 / D6: `eta` probe with three engines on the PC / Predicted vs measured decode within ±20 % for 3 other models; probe ≤ 60 s | open |
| L243 | 243 | Build | 4 / D9: working-set budget vs `CompressMessages`, qwen2.5:3b, 50-file repo / ≥ 2x tasks finished at an equal token budget | open |
| L244 | 244 | Build | 5 / D14: heaviness classifier on a replayed mixed trace / ≥ 30 % fewer prompt tokens; chat p50 ≤ +5 %; trust filter first | open |
| L245 | 245 | Build | 6 / D17: shard algorithm on a simulated 500-event attach/leave trace / Shard sizes within ±2; stable names; off by default | open |
| L246 | 246 | Build | 7 / D22: ladder_updown vs climb vs apex on the project eval set / Equal or better pass rate at ≤ 30 % of apex cost; budgets… | open |
| L247 | 247 | Build | 8 / D19: CRDT board fuzz (two writers, 1,000 operations) / Identical state in every interleaving | open |
| L248 | 248 | Build | 9 / EV-1: evolved scheduler weights replayed offline / Lower p95 wait and fewer misroutes than the hand-set weights on a… | unmarked |
| L249 | 249 | Build | 10 / D4: 49:15 split vs 46:18 / +10 % aggregate with 4 sessions; greedy-token parity | open |
| L250 | 250 | Build | 11 / D23: `p2pai chat` on a 50-file repo vs the IDE loop on one seeded bug / Same pass rate; ≥ 30 % fewer tokens; exit code `1`… | open |
| L251 | 251 | Build | 12 / D27: one question with three real sources, checked by a second person / Every quote matches its record; 100 % of claims… | open |
| L252 | 252 | Build | 13 / D28: 10 pages with terms `allowed` / `disallowed` / `unknown` / Asks on `unknown`, refuses on `disallowed`, never fetches… | open |
| L253 | 253 | Build | 14 / D29: the 17-licence / 11-flag registry and SPDX aggregation in a P2P-AI test — every id resolves, an unmapped string… | open |
| L254 | 254 | Build | 15 / D30: routing on a synthetic 20-model set with planted licences (permissive, NC, copyleft, unknown, contradictory) / Each of… | open |
| L256 | 256 | Build | 17 / D32: ctx buckets with alternating 8000/8192 requests / 1 load instead of N; prompt tokens unchanged | open |
| L258 | 258 | Machine | 19 / D36: `q8_0` KV with exact accounting on the PC / 2x slots at 8k; parity set unchanged | open |
| L259 | 259 | Measure | 20 / D38: `BenchmarkRank1024` before and after the snapshot / p99 −2x; golden explain identical; `-race` clean | open |
| L260 | 260 | Build | 21 (Pass 7) / D41: measure per-attempt overhead V and the accuracy of "previous task's class" from `route` records; replay them… | open |
| L261 | 261 | Build | 22 (Pass 9) / D43: one recorded agent run through one node, drafting on/off × prefix affinity on/off / Step time per arm; greedy… | open |
| L262 | 262 | Build | 23 / D47: size-ordered node queue on a replayed mixed trace / Chat p95 better; long-job p95 at most +25 %; no job past… | open |
| L263 | 263 | Machine | 24 / D52 / A1 live: the PC → remote VPS gateway with the new sender / Per-job tok/s ≥ 95 % of local decode at the real round… | open |
| L264 | 264 | Build | 25 (Pass 10) / D60: project detection on 200 public repositories against GitHub's own license API (licensee) / Agreement ≥ 97 %… | open |
| L265 | 265 | Build | 26 / D53/D55 P1: Go table test reproducing license-matrix §2 cell for cell, plus a fake-node test that a refused draft or… | open |

## [docs/features/git-commit-tool.md](../features/git-commit-tool.md) (1)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L146 | 146 | Build | Local commit (IDE, desktop app) | partial |

## [docs/features/master-gateway-design.md](../features/master-gateway-design.md) (2)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L171 | 171 | Build | 3 / Master registry service + root hub deploy, copy of decentralized code / The private master repository | unmarked |
| L174 | 174 | Build | 6 / Cloudflare domain, first live master + 2 Stuns servers / The private master repository, Pheonix | unmarked |

## [docs/features/network-selection-and-9router-plan.md](../features/network-selection-and-9router-plan.md) (1)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| NSR-27 | 259 | Measure | Measure first (owner rule: build only on measured gain): bench a 3×8 GB pool vs one 24 GB node on the same model before turning… | open |

## [docs/features/node-net-compose-desktop-design.md](../features/node-net-compose-desktop-design.md) (1)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L111 | 111 | Build | Start a long-running process, read output, send input, stop it / new `shell-session`: `process_start`, `process_read`,… | unmarked |

## [docs/features/tool-capability-plan.md](../features/tool-capability-plan.md) (1)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L170 | 170 | Build | 6 / Tool shortlist ranked by embeddings (the pool's embedding model) instead of words; keep it only if the scorecard improves | partial |

## [docs/features/universal-accounts-design.md](../features/universal-accounts-design.md) (1)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L179 | 179 | Build | System `git` binary, run with an argument list (no shell) / Home repositories | open |

## [docs/production-readiness.md](../production-readiness.md) (4)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L31 | 31 | Machine | Tests / Unit, integration, e2e, load, soak, 2-machine distributed test | partial |
| L32 | 32 | Build | AuthN/Z / Strong password hashing, server-side sessions, API keys, real roles, MFA | partial |
| L34 | 34 | Build | Transport / TLS on gateway, mTLS control plane, TLS pin | partial |
| L36 | 36 | Build | Inference / Real backend, sharded 4th cluster | partial |

## [docs/release-variants.md](../release-variants.md) (1)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L35 | 35 | Build | Web app / `web` image behind the `ingress` image, opt-in Compose profile `web` | unmarked |

## [docs/restructure/NEXUS-NODES-RESTRUCTURE.md](../restructure/NEXUS-NODES-RESTRUCTURE.md) (3)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L38 | 38 | Build | 10 / Move the master gateway and its frontend to the private master repository; P2P-AI becomes the public release | unmarked |
| L42 | 42 | Build | 14 / Limits on how many Dev-Orchestrators one user runs; public gateways carry a signed-in universal identity; gateways per IP;… | unmarked |
| NR-13 | 63 | Build | Repository split phases (page 06) and routing-studio controls in the private master repository | unmarked |

## [docs/roadmap/EMBODIED-NETWORK-PLAN.md](EMBODIED-NETWORK-PLAN.md) (9)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| ENW-PC-2 | 117 | Machine | Run the Private master with `MASTER_RECEIPT_LOG=on` on the owner's Linux server behind the Cloudflare tunnel; append receipts… | pc |
| ENW-PC-5 | 119 | Machine | Yield and resume on Windows (ENW-31): `p2phands serve --yield-idle-s 10 --yield-wait-s 120 --executor dry`; use the mouse during… | pc |
| ENW-PC-6 | 120 | Machine | "I'm here" switch in NEXUS Desktop on Windows (ENW-33): the card creates and removes the presence file, "here" is instant,… | pc |
| ENW-PC-7 | 121 | Machine | Signals between own machines on Windows (ENW-26): `p2phands listen` on the PC with a real device list hears `p2phands signal` of… | pc |
| ENW-23 | 135 | Owner | Hands benchmark: the ENW-10 simulated-app tasks as a signed benchmark pack, so executor models get a comparable "hands" score… | deferred: measured 2026-12-22 (217 items, docs/research/enw23-hands-benchmark-measurement.md). Not built as… |
| ENW-24 | 136 | Owner | Paid remote hands: a quote per step budget, paid from a prepaid session; the provider is paid only for a task that is done with… | deferred |
| ENW-25 | 137 | Owner | A2A front door: an outside A2A agent asks for hands as an A2A task; the owner's approval maps to A2A input-required. | deferred |
| ENW-32 | 144 | Owner | Hands provider in the other node languages. | deferred |
| ENW-35 | 147 | Owner | Credits for the first answer: the publisher of the pack that closes a gap first earns contributor credits. | deferred: minting credits needs the project owner's decision |

## [docs/roadmap/OWNER-GOALS-2026-12-05.md](OWNER-GOALS-2026-12-05.md) (8)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| G-01 | 21 | Machine | Runtime methods with no hardware change: parallel prompting without loading a model twice, smaller resident models so several… | Partial: design and calculations written; D1/D2 experiments open |
| G-02 | 22 | Measure | Built-in benchmarking, automatic configuration, an "Auto" setting, and model recommendation from measured runs with a universal,… | Partial: design written; D6 eta probe open |
| G-04 | 24 | Build | Mid-prompt capability for small models on projects larger than one context; test, debug and repair after the prompt / P2P-AI… | Partial: nexus MPI built; D9 eval open |
| G-18 | 38 | Build | NEXUS desktop: routing configuration UI with the same variants when joined to a P2P-AI gateway or in dev-orchestrator mode /… | Open: owned by the NEXUS Develop tab thread |
| G-19 | 39 | Build | NEXUS terminal CLI like Claude Code / Kimi Code, plus media CLIs (image, music, voice, video) / P2P-AI [brainstorm… | Open: owned by the NEXUS Develop tab / CLI thread |
| G-20 | 40 | Measure | Develop tab: projects and threads like Claude Desktop, swarm/sub-agent view like Antigravity, brainstorm/research split,… | Open: owned by the NEXUS Develop tab thread |
| G-22 | 42 | Build | A reserved IDE/ADE tab in the NEXUS desktop for the IDE later / nexus-engine Develop tab | Open: owned by the NEXUS Develop tab thread |
| G-12 | 32 | Owner | Fork the finished P2P-AI-IDE into the private master repository for autopilot and auto-improve with the master gateway | Deferred: only after the IDE is finished and the maintainer decides |

## [docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-A.md](PARTIAL-ROW-CLOSURE-2026-12-12-A.md) (18)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| PRC-A-01 | 18 | Machine | (PC) Live acceptance of Hermes against the gateway on an external Hermes install (row: Hermes integration). | open |
| PRC-A-03 | 20 | Machine | (PC) Docker upload-lifecycle run. | open |
| PRC-A-04 | 21 | Machine | (PC) Live real-gateway web artifact download check. | open |
| PRC-A-05 | 22 | Machine | (PC) More than two nodes: overload and aggregate-VRAM enforcement stress run. | open |
| PRC-A-07 | 24 | Machine | (PC) Two-machine LAN/WAN sharded run (S2/S4). | open |
| PRC-A-08 | 25 | Machine | (HW) CUDA and ROCm sharded builds verified on real hardware. | open |
| PRC-A-09 | 26 | Owner | (OWNER) Sharded production-readiness sign-off. | open |
| PRC-A-10 | 27 | Machine | (HW) CUDA, ROCm/HIP and Apple Metal stage-executor builds on real hardware. | open |
| PRC-A-11 | 28 | Owner | (OWNER) WAN public-CA certificates for TLS. | open |
| PRC-A-12 | 29 | Machine | (PC) Two-host LAN/WAN TLS stages 2-3 (also covers the TLS verification row). | open |
| PRC-A-13 | 30 | Machine | (PC) Linux Docker Engine host run of `p2p-network-check.py` and the `docker-p2p` port/isolation assertions (rows: network-check… | open |
| PRC-A-17 | 34 | Machine | (PC) Real-model `--real-model` load run. | open |
| PRC-A-18 | 35 | Machine | (PC) 24 h soak. | open |
| PRC-A-19 | 36 | Machine | (PC) Playwright run across the other node images plus streaming/job-record browser assertions. | open |
| PRC-A-20 | 37 | Machine | (HW) macOS hardware runs. | open |
| PRC-A-21 | 38 | Machine | (PC) Docker run with a real embedding model. | open |
| PRC-A-23 | 41 | Owner | (OWNER) KMS/HSM custody for the plan-signing key (`TODO(security)`). | open |
| PRC-A-24 | 42 | Machine | (HW) CUDA/ROCm/Metal per-backend runners. | open |

## [docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-B.md](PARTIAL-ROW-CLOSURE-2026-12-12-B.md) (34)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| PC-RS-1a | 20 | Machine | (PC/multi-host) PC-RS-1 on two hosts with one shared NFS or SMB volume (rename and fsync semantics of a network file system),… | open |
| PC-RS-3a | 23 | Machine | (PC/GPU) PC-RS-3's shared-VRAM check with a real Go node + Ollama on a real GPU (two models that do not fit together): no… | open |
| PRC-B-07 | 49 | Machine | (PC) Docker run of the embeddings/`/api/embed*` routes with a real embedding model. | open |
| PRC-B-08 | 53 | Machine | (PC) Hermes accepted end to end on a real install. | open |
| PRC-B-10 | 58 | Machine | (PC) Docker run of upload sessions on the PC. | open |
| PRC-B-12 | 64 | Machine | (PC) Real-gateway check of the web Results download button. | open |
| PRC-B-14 | 73 | Owner | (OWNER) Outside security review of the document parsers. | open |
| PRC-B-15 | 77 | Machine | (HW) Real 64 GB apex fleet test (needs one 64 GB+ device). | open |
| PRC-B-20 | 94 | Machine | (HW) Real-model run on two machines. | open |
| PRC-B-23 | 102 | Owner | (OWNER) KMS/HSM for the plan key (`TODO(security)`): needs an owner decision and a key service. | open |
| PRC-B-25 | 108 | Machine | (PC) Check of signed toolchain manifests with a real cosign on the PC. | open |
| PRC-B-26 | 112 | Owner | (OWNER) `git_commit` design choice (sandbox jobs run on a throwaway snapshot; question asked 2026-11-23). | open |
| PRC-B-27 | 113 | Machine | (PC) Real-stack smoke of `rerun_failures` and `format_check`. | open |
| PRC-B-28 | 117 | Machine | (HW) First macOS build and install on a real Mac (hardware not owned). | open |
| PRC-B-29 | 121 | Machine | (PC) PC real-model run of the federation hub and members. | open |
| PRC-B-34 | 141 | Owner | (OWNER) Operator fills in contacts and retention periods in `docs/policies/` and has them reviewed before publishing. Note: the… | open |
| PRC-B-35 | 145 | Machine | (PC) Admin GUI PC check list (`batch5`, never run). | open |
| PRC-B-36a | 146 | Machine | (PC) node parity and per-language comparison runs | open |
| PRC-B-37 | 152 | Owner | (OWNER) Removal of the deprecated stacks after the next release. | open |
| PRC-B-38 | 158 | Machine | -PC (PC) Two machines on one LAN: a Go node with `discovery_lan` joins a gateway with `GATEWAY_DISCOVERY_LAN=on` and the… | open |
| PRC-B-40 | 166 | Owner | (OWNER) Phase 6: live domain hosting and deployment. | open |
| PRC-B-42 | 171 | Machine | (PC) Trivy scan of the Jaeger image on the PC. | open |
| PRC-B-43 | 175 | Machine | (HW) Two-machine run (S2/S4) with a real Qwen3 30B MoE. | open |
| PRC-B-44 | 176 | Machine | (HW) CUDA and ROCm builds on matching GPUs. | open |
| PRC-B-45 | 180 | Machine | (PC) PC measurement to decide whether `GATEWAY_KV_EXACT` becomes the default. | open |
| PRC-B-46 | 184 | Machine | (PC) One-load PC check for alternating 8000/8192 requests. | open |
| PRC-B-47 | 188 | Machine | (PC) Trace replay to justify a default for `GATEWAY_TIER_SPILL_SEC`. | open |
| PRC-B-48 | 192 | Machine | (PC) Replayed agent-run measurement of the prefill-token saving. | open |
| PRC-B-50 | 214 | Machine | (PC) Tests: Full 24 h soak on a stable host; any test across two machines or a WAN. | open |
| PRC-B-53 | 218 | Machine | (PC) Transport: Run with real certificates over a WAN (two-host stages 2 and 3); C++ node on Windows has no native TLS (sidecar… | open |
| PRC-B-54 | 219 | Machine | (HW) Enrolment: Attested hardware claims need real TPM/GPU attestation on real hardware; not faked. | open |
| PRC-B-55 | 221 | Machine | (HW) Inference: Sharded inference routed in the live path; real GPU, ROCm and CUDA runs; two-machine run. | open |
| PRC-B-58 | 226 | Owner | (OWNER) Supply chain: Signed release in a registry, SLSA provenance, cosign verification of scanner downloads. | open |
| PRC-B-59 | 227 | Machine | (HW) Containers: Run on a dedicated Linux Docker Engine host and with GPU passthrough. | open |

## [docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-C.md](PARTIAL-ROW-CLOSURE-2026-12-12-C.md) (10)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| PRC-C-02 | 16 | Machine | (HW) R-005: exercise `GATEWAY_APEX_CLUSTER_MIN_VRAM_GB` (config.go `APEX_MIN_VRAM_GB`) with a real fleet of 64 GB or more. | open |
| PRC-C-03 | 17 | Machine | (BUILD/PC/HW) R-006: dedicated CPU inference backend (today CPU peers run Ollama on CPU; not required by the row). Progress… | open |
| PRC-C-06 | 20 | Owner | (OWNER) R-036: the reference demo site was unreadable; owner to confirm the `/support` page is acceptable or supply the reference. | open |
| PRC-C-08 | 24 | Machine | (PC) R-051: run the mTLS two-stage head and worker on Windows (today POSIX only, skipped on MinGW) and on two machines. | open |
| PRC-C-09 | 25 | Machine | (PC) R-055: Docker run on Linux Docker Engine plus a current green CI run recorded. | open |
| PRC-C-10 | 26 | Machine | (PC) R-055: real browser (Playwright) run through the P2P route. | open |
| PRC-C-13 | 35 | Machine | (PC) G-07: real-gateway run of the NEXUS-native lane advert on the owner's PC (NR-8). NEXUS-native parity with Ollama… | open |
| PRC-C-14 | 36 | Machine | (PC) G-09: dual-engine slot-split tuning run (NR-7, `engine_ledger.go`, `orchestrator_slots.go`) on the owner's PC. | open |
| PRC-C-15 | 37 | Machine | (PC) G-10: auto-cluster join/leave run with real volunteers (`autocluster.go`, NR-4/NR-6). | open |
| PRC-C-16 | 38 | Machine | (PC) G-13: live foreman run with a real tools node (NR-10, `foreman.go`). | open |

## [docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-D.md](PARTIAL-ROW-CLOSURE-2026-12-12-D.md) (4)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| PRC-D-01 | 18 | Owner | (HW) Two-machine real-model run over the mTLS channel with one GPU per machine (S4, deferred by the | open |
| PRC-D-05 | 26 | Machine | (HW) ROCm and CUDA stage builds on real hardware, and the 1-GPU vs 2-GPU benchmark (both already listed | open |
| PRC-D-08 | 39 | Owner | (OWNER) Rotate every secret that was in the root `.env` committed once (commit 3a6d2fd); it stays in git | open |
| PRC-D-09 | 41 | Owner | (OWNER) Ship the security logs to an append-only store if tamper evidence is wanted (logs are not | open |

## [docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-E.md](PARTIAL-ROW-CLOSURE-2026-12-12-E.md) (16)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| PRC-E-01 | 28 | Machine | (PC) Live `docker-p2p --backend gpu` run on the owner's Windows PC under the GPU safety rules (watch the display, archive in… | open |
| PRC-E-03 | 30 | Machine | (BUILD/PC, optional) Queues and events fully in Redis with no home replica (row: durable state; sessions and VRAM are done,… | open |
| PRC-E-04 | 31 | Machine | (PC) Real run of the AMD probes (`amd-smi`, DXGI) on the owner's PC (RX 7900 XT), recorded as hardware evidence (row:… | open |
| PRC-E-05 | 32 | Machine | (HW) Intel GPU probe on real hardware. | open |
| PRC-E-06 | 33 | Machine | (HW) Apple Silicon / macOS probe and ResourceMonitor on real hardware. | open |
| PRC-E-07 | 34 | Machine | (PC) Two-host LAN Docker acceptance run (rows: Docker acceptance, re-run all claims); the Linux Docker Engine run is PRC-A-13. | open |
| PRC-E-08 | 35 | Machine | (PC) Clean-checkout `docker-p2p` runs on Ubuntu and macOS (macOS also needs HW, PRC-A-20); Actions minutes are PRC-A-25. | open |
| PRC-E-13 | 40 | Machine | (PC) Compile and run the Windows branch of `verified_model.cpp` (PRC-D-06). | open |
| PRC-E-15 | 42 | Machine | (PC) Real-fleet run of automatic stage placement and lease re-placement (PRC-C-11b is the two-stage run). | open |
| PRC-E-18 | 45 | Owner | (OWNER) Live GHCR publish and verify. | open |
| PRC-E-20 | 47 | Owner | (OWNER) Decide on `buffers` 0.1.1 and on a CLA or DCO. | open |
| PRC-E-21 | 48 | Owner | (OWNER) Operator-completed abuse policy and incident-response policy (templates exist). | open |
| PRC-E-22 | 49 | Machine | (PC) Two-replica credits ledger run on a real Redis (PRC-B-32 was tested with miniredis only). | open |
| PRC-E-23 | 50 | Machine | (PC) Linux Docker Engine host run of `docker-p2p` with real Ollama for A7 and A9 (all five node images; PRC-A-13 covers the… | open |
| PRC-E-24 | 51 | Machine | (PC) Measure `GATEWAY_ROUTE_SNAPSHOT` on the PC, then decide whether it becomes the default (R-2 is built, off by default). | open |
| PRC-E-27 | 54 | Machine | (PC) Real two-node kill test of running-job failover: two real nodes on two machines, kill the node running a job (process kill… | open |

## [docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-F.md](PARTIAL-ROW-CLOSURE-2026-12-12-F.md) (20)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| PRC-F-00a | 16 | Machine | (PC) Volunteer stack on the PC with `--hardware cpu`: node log shows `max_concurrent_jobs` 2 and the gateway reports it. | open |
| PRC-F-03 | 29 | Machine | (PC) Full 24 h soak on a stable host (two attempts ended in host crashes, runs invalid). | open |
| PRC-F-04 | 30 | Machine | (PC) A passing real-model load run (`load-soak.sh --real-model`); the busy-node-taken-for-gone fault was fixed by PR #592, the… | open |
| PRC-F-16a | 52 | Build | (BUILD/OWNER) Shared page package cut in P2P-AI (its pages in `P2P-AI-Desktop/app/src/` are coupled to Tauri IPC /… | open |
| PRC-F-17a | 54 | Machine | (PC) NEXUS Desktop P2P-AI Network screen check in the real shell and signed installers with sidecars. | open |
| PRC-F-18 | 55 | Machine | (BUILD, PC) E8: dynamic re-slicing between sessions, more than two stages, two machines (S4). | open |
| PRC-F-19 | 56 | Build | (BUILD) E9d: shared `.nxu` training (X4 choice, OWNER). | open |
| PRC-F-20 | 57 | Machine | (BUILD/PC/HW) E10: Nexus swarm protocol, gateway swarm grants, `nexus-swarm` engine, MoE expert slices across nodes. Progress… | open |
| PRC-F-21 | 58 | Machine | (BUILD/PC) E11: NEXUS automatic peering and model sharing on its own network, opt-in. Progress 2027-01-01: library/contract done… | open |
| PRC-F-22 | 59 | Owner | (OWNER) Upstream asks U1 to U3 in nexus-engine. | open |
| PRC-F-25a | 65 | Machine | (HW) Live run of the IDE macOS sandbox and Codex runner on a Mac. | open |
| PRC-F-26 | 67 | Machine | (HW) `codex-macos` backend (needs a Mac). | open |
| PRC-F-27 | 68 | Machine | (PC) One full PC local-ci pass of the merged M-work. | open |
| PRC-F-28 | 71 | Build | (BUILD) R-3: split the gateway package along trust lines (`registry`, `sched`, `attach`, `api`, `agent`, `federation`, `master`)… | open |
| PRC-F-28a | 75 | Build | (BUILD) R-3: `internal/registry` rest: `Registry`, `Node`, `Config`, `routeSnapshot`, reputation; export fields behind… | open |
| PRC-F-28b | 76 | Build | (BUILD) R-3: `internal/attach` (`node_attach`, heartbeats, streams) on top of `registry` and `sched`. Progress 2026-12-25:… | open |
| PRC-F-28c | 79 | Build | (BUILD) R-3: `internal/api` rest (`api_*` endpoints, key store/auth, middleware). Progress 2026-12-25: extracted… | open |
| PRC-F-28d | 82 | Build | (BUILD) R-3: `internal/agent` rest (`agent_runs*`, tools, missions, approve guard); then grow `federation` and `master` from… | open |
| PRC-F-36 | 120 | Machine | (PC) A live flood and abuse run (OWASP ZAP or the load test with hostile clients) against the Docker stack. | open |
| PRC-F-37 | 121 | Machine | (BUILD/PC/HW) Prompt/response drift check and redundant sampling for shard stage output (the canary and duplicate checks cover… | open |

## [docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-G.md](PARTIAL-ROW-CLOSURE-2026-12-12-G.md) (18)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| PRC-G-01 | 19 | Machine | (BUILD) R-001, R-066: macOS and Linux node and Node Manager packages, following the Windows installer recipe… | open |
| PRC-G-07 | 26 | Machine | (PC) R-015: check ETA error against real runs on the owner's PC and record the result. | open |
| PRC-G-13 | 33 | Machine | (PC) R-053: two-host run where gateway and node announce different `protocol_min/max` ranges and the negotiated version is… | open |
| PRC-G-14 | 34 | Owner | (OWNER) R-053: the original prompt named gRPC; decide to drop it (write an ADR) or build it. | open |
| PRC-G-17 | 37 | Machine | (HW) R-067: Metal on a Mac (with PRC-A-20); ROCm and CUDA stage builds stay PRC-D-05. | open |
| PRC-G-18 | 51 | Machine | (PC) G-14: two real gateways plus a federation hub exchanging inventory digests and shared boards… | open |
| PRC-G-19 | 52 | Machine | (PC) G-16, NEXUS-NODES-RESTRUCTURE row 11: drive a real gateway from the studio in the private master repository with each… | open |
| PRC-G-20 | 53 | Machine | (PC) G-24: Codex Windows sandbox steps C2 and C4 on the owner's PC (codex-windows-sandbox); bundled installers… | open |
| PRC-G-21 | 54 | Machine | (PC) G-25: licence checkbox, gate and licence pools end to end against a real gateway and NEXUS node (LIC-6, LIC-7, LIC-10,… | open |
| PRC-G-22 | 55 | Machine | (PC) G-01: D1 experiment, two concurrent chats on one loaded model against two loads (brainstorm 01 section 10); runtime side is… | open |
| PRC-G-23 | 56 | Machine | (PC) G-01: D2 experiment from the same queue, recorded in HistoryTest. | open |
| PRC-G-25 | 58 | Machine | (PC) G-04: D9 evaluation, a small model on a project larger than one context with test, debug and repair afterwards; engine… | open |
| PRC-G-27 | 60 | Machine | (PC) G-08: run PRC-G-26 on Windows 11 Docker Desktop and Linux Docker Engine. | open |
| PRC-G-28b | 62 | Machine | (PC) G-17: screen-check "My boards" on Windows (Edit mode on/off, add/rename/move/complete/delete cards, column reorder, restart… | open |
| PRC-G-29d | 67 | Machine | (PC) G-26: measured trial on the PC of evolved weights / cost model / learned eviction against the live gateway (applying them… | open |
| PRC-G-30 | 73 | Owner | (OWNER) Row 12: decide when the IDE counts as finished and the private fork starts (same decision as G-12 and Private PRV-12… | open |
| PRC-G-31 | 77 | Machine | (PC) `nexus-native`: run `scripts/p2p-runtime-parity-gate.py` per model on the owner's PC after the 2026-11-21 failures (77 of… | open |
| PRC-G-32 | 78 | Build | (BUILD) `nexus-native`: the engine-side fixes for the failed parity checks (tracked in the NXLLM roadmap of nexus-engine; no id… | open |

## [docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-H.md](PARTIAL-ROW-CLOSURE-2026-12-12-H.md) (6)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| PRC-H-03 | 15 | Machine | (PC) C++ stage head caller cancel, token streaming and version negotiation across two real hosts with real GPU stages (loopback… | open |
| PRC-H-04 | 16 | Machine | (PC) IDE checks of IDE ROADMAP I8g: I6a live Open VSX install, I6b webview, I7 side-by-side TandemForge real-model run, X in a… | open |
| PRC-H-09 | 23 | Machine | (PC) Live chaos run on the owner's PC: `scripts/load-soak.sh --chaos daemon/disk/memory` with the `--allow-*` flags (dry-run… | open |
| PRC-H-15 | 25 | Machine | (PC) G-17: screen check of the Develop tab Edit boards mode on the owner's PC. | open |
| PRC-H-16 | 26 | Build | (BUILD) G-17 / D26: the ADE/IDE app part of the Develop-tab design. The design exists: [D25/D26 in… | open |
| PRC-H-14 | 28 | Machine | (PC) G-08: build and start `dev debug gateway`, attach from the IDE on the PC with the written launch.json, hit a breakpoint;… | open |

## [docs/roadmap/POLYGLOT-ZEROTRUST-CRYPTO-RUSTYFILES-LOOP-PLAN.md](POLYGLOT-ZEROTRUST-CRYPTO-RUSTYFILES-LOOP-PLAN.md) (2)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| P2P-NEXT-FS-03 | 50 | Machine | Build native cross-platform `exec` tool (Windows/macOS/Linux) (`P2P-AI-Desktop/core/src/rustyfiles.rs`; `p2p-nativebox` hook… | Partial |
| P2P-NEXT-PAY-04 | 127 | Build | Desktop UI for Rent/Earn Crypto, dual-ledger viewer (Credits + Crypto), and receipt explorer / `P2P-AI-Desktop/app` | Partial (2027-01-01: src/dualLedger.ts, src/components/DualLedgerCard.tsx mounted on pages/Usage.tsx, and… |

## [docs/security-model.md](../security-model.md) (4)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L13 | 13 | Build | Fake gateway / TLS + node-side TLS pin | unmarked |
| L14 | 14 | Build | Rogue/forged plan / Ed25519-signed plans, expiry, nonce; node re-checks policy (ADR-006) | unmarked |
| L18 | 18 | Build | Eavesdropping on activations / mTLS TLS 1.3 | unmarked |
| L22 | 22 | Build | Privacy of prompts on volunteer nodes / Known risk: nodes see their shard of data. Trust levels (private/trusted/public) with a… | unmarked |

## [docs/security/audit-2026-12-05.md](../security/audit-2026-12-05.md) (3)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| AUD-P2P-03 | 38 | Build | High (accepted) / Moderate / CWE-1395 | open |
| AUD-P2P-07 | 42 | Build | High (17 advisories) / CWE-400, CWE-345, CWE-354 | open |
| AUD-P2P-08 | 43 | Build | Low / CWE-1104 | open |

## [docs/testing/two-host-tls-test-plan.md](../testing/two-host-tls-test-plan.md) (2)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| L15 | 15 | Machine | 2 / Two machines on one LAN (for example the maintainer's Windows PC as the node, a Linux machine or VM as the gateway) /… | unmarked |
| L16 | 16 | Build | 3 / Two machines on different networks (gateway on a public address or VPS, node behind home NAT) / Public CA (for example Let's… | unmarked |

## [docs/roadmap/SHEPRD-CONCEPTS-PLAN.md](SHEPRD-CONCEPTS-PLAN.md) (37)

| Row | Line | Lane | Goal | What the row says now |
|---|---|---|---|---|
| SHP-1 | 71 | Build | I, then E, T | ~ I built incl. UI 2026-12-22 (Path locks panel, person-only force unlock; the chat agent claims before each… |
| SHP-2 | 72 | Build | Turn checkpoints as hidden Git refs (refs/nexus/checkpoints/<branch>/<n>): a temporary index captures tracked + untracked… | ~ I built incl. UI 2026-12-22 (Checkpoints in Source Control; automatic checkpoints around agent turns,… |
| SHP-3 | 73 | Build | Agent worktrees. "New worktree for this agent / mission" (git worktree add under the app's data folder, never inside the repo),… | ~ I built incl. UI 2026-12-22 (Source Control > Agent worktrees; removal only after a report and a second… |
| SHP-4 | 74 | Build | Overlap reports ("pods"). Each agent announces plan PATH [SYMBOL]; the store reports other agents (other worktrees, and via… | ~ I built incl. UI 2026-12-22 (plans shared by a repository's worktrees, staged check, chat agent announces… |
| SHP-5 | 75 | Build | Repository memory shared across worktrees. Markdown is the source of truth, SQLite FTS index rebuildable; scoped reads (an… | ~ I built incl. UI 2026-12-22 (Agent workspace > Repository memory; notes shared by all worktrees; assistant… |
| SHP-6 | 80 | Build | Line-anchored review notes → one prompt. Notes on diff lines or files, numbered; "Send to agent" builds one prompt (path:line,… | ~ I built incl. UI 2026-12-22 (notes beside every diff, prompt into the chat box or Copy) |
| SHP-7 | 81 | Build | Annotate a page for the agent in the native browser (NTI-10): pick element / region, selector path + text + short HTML snippet +… |  |
| SHP-8 | 82 | Build | Test rail. nexus rail run -- <cmd> (and the IDE Run panel) streams per-test pass/fail into a side panel using the existing… | ~ I built 2026-12-22 (Run and test side panel, docs/features/test-rail.md in nexus-p2p-ide); E (nexus rail)… |
| SHP-9 | 83 | Build | Rewind and fork. Rewind a stopped chat to before a prompt (conversation and, optionally, files via SHP-2 checkpoints, with typed… | ~ I built incl. UI 2026-12-22 (Rewind and Fork in Agent chat; files only through the turn's start checkpoint… |
| SHP-10 | 84 | Build | Review service over MCP. Expose the Quality hub (QAH) as a review service an agent or another app can call, and accept external… |  |
| SHP-11 | 89 | Build | Durable turns. Journal each agent turn and queue (prompt, attachment paths, origin) before dispatch; after a crash everything… |  |
| SHP-12 | 90 | Build | Session daemon. Move Develop work loops and nexus agent sessions into a per-user daemon (supervisor.rs grows a session role) so… |  |
| SHP-13 | 91 | Build | Event stream with cursors. INSTANCE:SEQ cursors and wait commands over the coord / Develop stores so scripts and agents never… |  |
| SHP-14 | 96 | Build | Task budgets with one root ledger. turns / tokens / seconds; reserve a turn before dispatch, return it if delivery is refused;… | ~ I built incl. UI 2026-12-22 (Budget bar in Agent chat; reserve/release/settle in core agent_turn.rs,… |
| SHP-15 | 97 | Build | Proposed provider failover. When a provider returns a real usage-limit error (typed, not text-matched), offer "switch and share… |  |
| SHP-16 | 98 | Build | Traces. Redacted FTS index of agent sessions (NEXUS's own, and opt-in Claude Code / Codex session files) with "which session… |  |
| SHP-17 | 103 | Machine | Person-first machine lease queue. Exclusive driver lease on a machine (the owner's PC, a browser broker session, a VM) with… | ~ N built 2026-12-22 (SHP-N5, gateway coordinator queues) |
| SHP-18 | 104 | Build | Teleport a worktree (unpushed commits + uncommitted changes, secret-scanned) to another machine over nexus-swarm; smart dispatch… | ~ N built 2026-12-22 (SHP-N7 below): a checkout moves between two machines of a fleet, in Go, over the reach… |
| SHP-19 | 105 | Build | Needs-you overview across machines: agents waiting first, then running, then done; answer from the row; snooze a busy chat until… |  |
| SHP-20 | 110 | Owner | Capped automations. Declarative steps (pull, run check, start agent with prompt) with required token and time caps, approval… |  |
| SHP-21 | 111 | Build | Declarative UI mods. A folder of JSON describing status items, side panels and palette commands, drawn in the app theme; no code… |  |
| SHP-22 | 112 | Build | One command catalog. One table generates the CLI subcommands, MCP tools and palette entries, so every Develop / coord action is… |  |
| SHP-23 | 113 | Machine | Demo mode with a scripted fake backend and a journal of what would have happened; used by the click-through screenshot harnesses… |  |
| SHP-24 | 114 | Build | Local merge queue for many threads. Threads offer commits; a private checkout assembles a replaceable future branch and runs the… |  |
| SHP-25 | 115 | Build | Nightly consolidation ("dreaming") for coordinator memory: summarise the day's notes and lessons (LRN) into proposals the person… |  |
| SHP-N1 | 129 | Machine | My fleet: a signed membership log. Each of a person's machines and phones signs add / remove / label operations with its node… | ~ built 2026-12-22: library internal/fleet + gateway carrier fleet_log.go (GATEWAY_FLEET_LOG, /v1/fleet/log,… |
| SHP-N3 | 131 | Machine | End-to-end tunnel inside relayed streams with a post-quantum hybrid handshake (X25519 + ML-KEM-768, FIPS 203) so the relay only… | ~ built 2026-12-22 in Go (internal/reach/keyexchange.go, tlshello.go, watchconn.go). Correction of the row:… |
| SHP-N6 | 134 | Machine | Smart dispatch across my fleet. "Where should this run?" ranks my machines by free slots, hardware claims, fit card and network… | ~ read-only slice built 2026-12-22 in the Go gateway: POST /v1/fleet/dispatch answers a live member's signed… |
| SHP-N7 | 135 | Machine | Teleport a workspace between my machines. Move a checkout with unpushed commits and uncommitted changes, secret-scanned,… | ~ built 2026-12-22 in Go (internal/teleport, reach/devicetls.go, p2pnode --teleport-op… |
| SHP-N8 | 136 | Build | Borrow a sandbox or VM on another of my machines with the same claim commands as a local one, when the local slots are full |  |
| SHP-N9 | 137 | Build | Phone and browser remote control. Pair with a code both sides confirm (dual approval); follow agents, answer their questions and… |  |
| SHP-N10 | 138 | Machine | Typed host API when SSH is off. A host whose SSH is disabled by policy is still reachable for chats, terminals and files through… | ~ built 2026-12-26 in Go (internal/hostapi, p2pnode --host-op… |
| SHP-N11 | 139 | Machine | Fleet-wide traces and usage. Agent session index and token / credit usage replicated across my machines, bound to the host id… | ~ built 2026-12-26 in the Go node (internal/fleetview, internal/node/fleet_usage.go, config… |
| SHP-N12 | 140 | Machine | Shared workspace layout per node. One small document per node (bounded size and counts) listing its workspaces and agent tabs,… | ~ built 2026-12-26 in the Go node (internal/fleetview, p2pnode --view-op… |
| SHP-N13 | 141 | Machine | Read-only session sharing. A live link or a fixed snapshot of an agent conversation for a guest, end-to-end encrypted, admission… | ~ built 2026-12-26 in Go (internal/convshare, internal/convo, p2pnode --share-op… |
| SHP-N14 | 142 | Machine | My fleet as local CI runners. Idle machines of my fleet take queued local-CI replay jobs (the owner's "prove CI locally before… | ~ N built 2026-12-26 in Go (internal/fleetci, p2pnode --ci-op offer\/run\/list\/fetch\/cancel\/verify); see… |
| SHP-N15 | 143 | Machine | Forward a listening port of a remote agent's dev server to my machine over the tunnel, loopback only, opt-in per port, shown in… | ~ built 2026-12-22 in the Go agent (internal/reach/portforward.go, portforwardadmin.go; p2preach serve… |
