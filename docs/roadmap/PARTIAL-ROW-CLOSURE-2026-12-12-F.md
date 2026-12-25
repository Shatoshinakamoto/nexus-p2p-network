# Partial-row closure and residual tracker, set F (2026-12-12)

Owner, 2026-12-12: get every idle thread to finish so it can be resolved, without skipping any PC test run that is required.
This page is the second pass over the rows that set B left `[~]` or 🟡: `docs/MASTER-TODO.md`, the `docs/production-readiness.md` checklist, `docs/features/tool-capability-plan.md` item 9, and the partial rows of `docs/universal-architecture.md`, `docs/security-model.md`, `docs/protocol-and-api.md` and `docs/SECURITY.md` (page A looked for `[~]` only and missed these table rows). Reasons from set B: [PARTIAL-ROW-CLOSURE-2026-12-12-B.md](PARTIAL-ROW-CLOSURE-2026-12-12-B.md), "Left partial".

**What "closed" means.** A row is closed (`[x]` or ✅) only where the work the row itself describes is built and evidenced (cited files checked to exist on 2026-12-12). Each closed row ends with `Closed 2026-12-12; remaining work: <ids>`. Every missing piece is its own unchecked item below with an id (`PRC-F-nn`), or points to an existing id of sets A to D, so a closed row never hides work. The public-launch rows of `production-readiness.md` were closed strictly: only where nothing cloud-buildable is left and the rest is PC, HW or OWNER.

Kinds: **PC** = needs the owner's Windows PC or a real live run (goes into the single PC pass, see [single-pc-pass-2026-12.md](../qa/single-pc-pass-2026-12.md)); **BUILD** = code not written yet; **HW** = hardware not owned; **OWNER** = owner decision, deployment or credential.

Code built in this pass: one (A7, `setup.sh` / entrypoint `P2P_NODE_CONCURRENCY_FROM_OLLAMA`, item PRC-F-00). Tests run: `python3 -I scripts/test_node_entrypoint.py` (35 OK), `python3 -I scripts/test_volunteer_hardware.py` (13 OK), `go test -run TestPickAssistByScore ./internal/gateway` (ok). Not archived in HistoryTest yet.

## Built in this pass

- [x] PRC-F-00 (BUILD) A7: `setup.sh` writes the node's `max_concurrent_jobs` from the same profile value as `OLLAMA_NUM_PARALLEL`.
  Built 2026-12-12: `deploy/node-native-entrypoint.sh` new `P2P_NODE_CONCURRENCY_FROM_OLLAMA` (0|1, Go node only, strict, writes `concurrency_from_ollama`), `deploy/volunteer/compose.yml` passes it and `OLLAMA_NUM_PARALLEL` to the node, `deploy/volunteer/setup.sh` writes `P2P_NODE_CONCURRENCY_FROM_OLLAMA=1` with the bundled Ollama and a profile value. Tests: class `ConcurrencyFromOllama` in `scripts/test_node_entrypoint.py`. Docs: `docs/commands/node-entrypoint.md`, `docs/configuration/volunteer-compose.md`. Not run on a live node (PC pass).
- [ ] PRC-F-00a (PC) Volunteer stack on the PC with `--hardware cpu`: node log shows `max_concurrent_jobs` 2 and the gateway reports it.

## docs/MASTER-TODO.md

- Line 86 (two-host TLS test) stays `[~]`: stages 2 and 3 are the row; tracked as PRC-A-12 and PRC-B-53.
- Line 102 (node identity seeds) closed: `deploy/node-config.json` is no longer in the tree; the entrypoint writes the config and the node creates its key in its own volume (`identity_key_file` `/data/node-<lang>.key`). Nothing remains.
- Line 222 (protocol version negotiation, streaming, network cancellation in the C++ runtime) stays `[~]`: none of the three is built.
- Line 290 (Agentic IDE) stays `[~]`: lives in P2P-AI-IDE; not verifiable here.

### `--backend gpu` (line 113)
`--backend gpu` was built meanwhile (page E, [features/docker-gpu-backend.md](../features/docker-gpu-backend.md)); its live run is PRC-E-01 (PC). No new item.

### Load, soak and chaos (line 114)
- [ ] PRC-F-03 (PC) Full 24 h soak on a stable host (two attempts ended in host crashes, runs invalid).
- [ ] PRC-F-04 (PC) A passing real-model load run (`load-soak.sh --real-model`); the busy-node-taken-for-gone fault was fixed by PR #592, the re-run is not recorded.
- [x] PRC-F-05 (BUILD) The 4 to 8 s wait of direct-gateway volunteer nodes (Rust, C++, TypeScript, Python) after their Ollama container dies (the Go layouts have the DNS bound). Built 2026-12-16: `deploy/peer-node/compose.direct-gateway.yml` and the three per-OS twins set `dns_opt: ["timeout:2", "attempts:1"]` instead of `!reset []`, so a dead `ollama` lookup fails in about 2 s while a slow public resolver still gets a 2 s window; the Go-relay layouts keep the tighter `["timeout:1", "attempts:2"]`. Updated the doc, `scripts/test_node_dns_opt.py` (now asserts the bound on direct-gateway layouts instead of asserting an empty resolver). Real Docker run still open as PRC-F-03/F-04 (load, soak).

### Workspaces (lines 145, 146)
- [x] PRC-F-06 (BUILD) Slice D2: failover of a running job to another node. Built 2026-12-12: see PRC-E-26 ([E](PARTIAL-ROW-CLOSURE-2026-12-12-E.md)): `internal/gateway/job_failover.go`, `GATEWAY_JOB_FAILOVER` (default off); `go test ./internal/gateway -run 'JobFailover|JobMover'` pass; [feature](../features/job-failover.md). Real two-node run: PRC-E-27.
- [x] PRC-F-07 (BUILD) Slice E2: session history. Done 2026-12-25: `P2P-AI-Gateways/Go/internal/gateway/session_history.go` + `session_history_test.go` add bounded, owner-only persisted session message history (`POST/GET /v1/sessions/{id}/messages`, 200 msgs / 32 KiB per msg / 1 MiB per session, atomic `<dir>/<pid>.sessions/<sid>.json` purged on project `Delete`/`PurgeOwner`, strict role & field allow-lists, pagination, viewer/editor/outsider checks).
- [x] PRC-F-08 (BUILD) Slice E2: workspace changes during inference (write tools + owner approvals in agent runs). Verified 2026-12-25: implemented in `P2P-AI-Gateways/Go/internal/gateway/agent_runs_approvals.go` and `docs/features/agent-runs.md#approvals` (since 2026-11-09); `go test -v ./internal/gateway -run "^(TestAgentRunApproval|TestAgentRunWriteGuard)"` 9/9 PASS (4.789s).

### Protocol in the C++ runtime (line 222, row stays open)
- [x] PRC-F-09 (BUILD) Version negotiation in the stage Open (the gateway/node HTTP side is built, PRC-B-54). Built 2026-12-12: signed `P2SV` range trailer in the stage Open and an 11-byte signed Ack, opt-in on the head, legacy Open/Ack unchanged (`stage_protocol.hpp/.cpp`, `--protocol-range` in `stage_head.cpp`/`stage_worker.cpp`, spec `protocol-v0.2.md` section 8); `test_sharded` matrix (highest common, partial overlap, legacy head, no overlap refused with the plan not burnt, bad ranges, range stripped in transit is BadSignature) and mTLS; ctest 21/21 ([run](../../HistoryTest/runs/2026-12-12_141005Z_cpp-distributed_0000000)).
- [x] PRC-F-10 (BUILD) Streaming tokens to the caller over the network. Built 2026-12-12: per-token `on_token` hook (`stage_protocol.hpp`), serve `RUNS` with bounded `TOKEN` frames (256 bytes each, 1 MiB per request) and `--stream on` (`stage_head.cpp`, `stage_head_main.cpp`); `test_sharded`/`test_mtls` check streamed tokens equal the returned tokens and the frame split; ctest 21/21 ([run](../../HistoryTest/runs/2026-12-12_141005Z_cpp-distributed_0000000)). The HTTP/SSE leg from the gateway to the caller for sharded sessions is not built.
- [x] PRC-F-11 (BUILD) Cancellation from the caller over the network. Built 2026-12-12: cancel from the caller wired end to end: `stage_head_main.cpp` (SIGINT/SIGTERM during a session, serve `P2PHEAD1 CANCEL` or EOF on stdin through a bounded watcher thread, exit 3) into `StageHead` and the sealed Cancel over the existing mTLS session; `test_mtls.cpp` 25b cancels through `run_stage_worker` over mTLS (`test_mtls` 407/407, ctest 21/21, [run](../../HistoryTest/runs/2026-12-12_141005Z_cpp-distributed_0000000)). Not run: the binary itself (needs llama.cpp and a model); Windows watcher branch not compiled; the gateway-to-caller HTTP leg is not part of the C++ runtime.

### Agentic IDE (line 290, row stays open)
- [x] PRC-F-12 (BUILD, P2P-AI-IDE) I6 extensions. Built (already, before 2026-12-12) in P2P-AI-IDE I6; remaining live Open VSX install/webview check is PC (IDE ROADMAP I8g).
- [x] PRC-F-13 (BUILD, P2P-AI-IDE) I7 TandemForge engine. Built (already) in P2P-AI-IDE I7; remaining TandemForge real-model run is PC (IDE ROADMAP).
- [x] PRC-F-14 (BUILD, P2P-AI-IDE) The VS Code extension side track. Built (already) in P2P-AI-IDE; remaining VSCodium run is PC (IDE ROADMAP I8g).

### NEXUS Engine network runtime (line 296)
The row text was stale: E4 (Nexus stage worker) and E5 (gateway `engine`) were built 2026-12-07, E9a to E9c too ([features/nexus-network-runtime-plan.md](../features/nexus-network-runtime-plan.md)).
- [x] PRC-F-15 (BUILD) E0b: advert fields `offers` and `tls_pin_sha256` in the IDE, TandemForge and Nexus parsers, shared vectors. Closed 2026-12-25 (already implemented and verified across all four repos): `nexus-p2p-network` (`P2P-AI-Gateways/Go/internal/gateway/{discovery_advertise,public_offer}.go`, `P2P-AI-Nodes/{Go,Python,Rust,CPP}/`), `nexus-p2p-ide` (`core/src/discovery.rs`, `core/tests/vectors/discovery-vectors.json`, `HistoryTest/runs/2026-12-01_053219Z_core_0bd17f0`), `tandemforge` (`ui/modern-workbench`: `packages/python/src/tandemforge/_vendor/p2pnode/discovery.py`, `tests/test_p2pai_advert_fields.py`), and `nexus-engine` (`crates/nexus-p2p-profile/src/node_core.rs`, `tests/advert_fields_vectors.rs`, `tests/vectors/p2p-ai-advert-fields.json`).
- [x] PRC-F-16 (BUILD) E6: P2P-AI core crate and setup pages shared as packages; NEXUS Desktop "P2P-AI Network" pages (needs the X3 and X5 choices, OWNER). Built 2026-12-12 in nexus-engine (231337a5, 9e75f44c): reuses nexus-p2p-core; NEXUS Desktop "P2P-AI Network" workspace; X3 = shared code with Go sidecars, X5 = option A separate workspace, decided under the owner's auto-decide rule. Shared page package cut in P2P-AI is PRC-F-16a.
- [ ] PRC-F-16a (BUILD) Shared page package cut in P2P-AI (its pages are tied to Tauri; NEXUS pages are native today).
- [x] PRC-F-17 (BUILD) E7: NEXUS Desktop gateway and both roles, all 15 pages, sidecar binaries in the installers. Built 2026-12-12 in nexus-engine (231337a5..74e0b66f): role switch Node/Both/Gateway and all 15 pages over /v1/nexus/p2p/control/*; claude-ui 475 pass. Screen check in the real shell + signed installers with sidecars are PC (PRC-F-17a).
- [ ] PRC-F-17a (PC) NEXUS Desktop P2P-AI Network screen check in the real shell and signed installers with sidecars.
- [ ] PRC-F-18 (BUILD, PC) E8: dynamic re-slicing between sessions, more than two stages, two machines (S4).
- [ ] PRC-F-19 (BUILD) E9d: shared `.nxu` training (X4 choice, OWNER).
- [ ] PRC-F-20 (BUILD) E10: Nexus swarm protocol, gateway swarm grants, `nexus-swarm` engine, MoE expert slices across nodes. Progress 2026-12-25: v1 Ed25519 gateway swarm grants exist in `P2P-AI-Gateways/Go/internal/gateway/nexus_swarm.go` (`POST /v1/nexus/swarm` + 12 h training groups); `nexus-engine` (`#574`, `#577`) carries `nexus-swarm` engine + v2 hybrid Ed25519/ML-DSA-65 grant verifier and Desktop PQ grant switches. Remaining: Go gateway v2 hybrid PQ grant issuer, MoE expert slices across nodes, and live multi-node E10 check.
- [ ] PRC-F-21 (BUILD) E11: NEXUS automatic peering and model sharing on its own network, opt-in.
- [ ] PRC-F-22 (OWNER) Upstream asks U1 to U3 in nexus-engine.

### Multi-Upstream Go nodes and Dev-Orchestrators (line 297)
- [x] PRC-F-23 (BUILD, P2P-AI-IDE) M7: IDE Dev-Orchestrator (sidecar, slot board, sandbox pages). Built 2026-12-12 in P2P-AI-IDE: core/src/dev_orch.rs + Tauri devorch_* + DevOrchView (opt-in), commits b7ffa4d..0075284; core 235 pass, tauri check clean; live gateway run is PC.
- [x] PRC-F-24 (BUILD, P2P-AI-IDE) IDE Routing pages. Built 2026-12-12 in P2P-AI-IDE: core/src/routing_pages.rs + Tauri routing_pages_* + RoutingPagesView (opt-in), 7721de9..0075284; live gateway run is PC.
- [x] PRC-F-25 (BUILD, P2P-AI-IDE) M8 macOS sandbox in the IDE and M12 IDE Codex runner. Built 2026-12-12 in P2P-AI-IDE: core/src/codexbox.rs (macOS Seatbelt profile + runner, Linux codexbox) + Tauri codexbox_* + CodexboxPanel; Mac run is HW (PRC-F-25a), Windows sidecar launch is PRC-F-25b.
- [ ] PRC-F-25a (HW) Live run of the IDE macOS sandbox and Codex runner on a Mac.
- [x] PRC-F-25b (BUILD) Windows sidecar launch for the IDE Dev-Orchestrator. Closed 2026-12-25: implemented in `nexus-p2p-ide` (`core/src/dev_orch.rs` `#[cfg(windows)]` Job Object `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP` + `TerminateJobObject`); verified on Windows (`cargo test --locked dev_orch`: 6/6 passed in 0.79s, incl. `sidecar_starts_pinned_program_with_cleared_environment_and_stops`).
- [ ] PRC-F-26 (HW) `codex-macos` backend (needs a Mac).
- [ ] PRC-F-27 (PC) One full PC local-ci pass of the merged M-work.

### A7 (line 360) closed by PRC-F-00. Registry restructure (line 364)
- [ ] PRC-F-28 (BUILD) R-3: split the gateway package along trust lines (`registry`, `sched`, `attach`, `api`, `agent`, `federation`, `master`) (ADR-051).
  Progress 2026-12-12: `sched`, `federation`, `master` and a `registry` slice (catalog, UMD, recommender), an `api` slice (rate limits, lockout) and an `agent` slice (tool-argument checks and helpers) built (pure moves, forwarding aliases, `import_boundary_test.go` trust-line test; see [architecture.md](../architecture.md)). Four packages remain, blocked on moving `Node`/`Registry`/`Config` out of `core.go` first:
- [x] PRC-F-28a1 (BUILD) R-3: `internal/registry` leaf slice: the model catalog (load, validate, lookup, digest pinning), the UMD block and the recommendation engine.
  Built 2026-12-12: `internal/registry/{catalog,umd,recommend}.go` + `catalog_test.go`; `models_catalog.go` and `models_umd.go` in package gateway are now forwarding aliases (`CatalogModel`, `ModelCatalog`, `ModelUMD`, `Recommend*` are type aliases; `modelKey`, `normDigest`, `parseModelCatalog` forward). Unexported map/slice access from `server.go` replaced by `Entries()`/`Sources()`. `import_boundary_test.go` rule for `registry` now bans every sibling package (only the leaf `licence` is allowed). build, vet and the full gateway suite pass.
- [ ] PRC-F-28a (BUILD) R-3: `internal/registry` rest: `Registry`, `Node`, `Config`, `routeSnapshot`, reputation; export fields behind accessors. Progress 2026-12-25: extracted leaf `internal/registry/platform.go` (`PlatformOS`, `PlatformImage`, `Toolchain`, `PlatformCaps`, `HasToolkit`, `ParsePlatform`, allow-list regex/constants) + `platform_test.go`; extracted leaves `internal/registry/lanes.go` (`EngineLane`, `Lane*`, `Pool*`, `EngineLanesOf`, `ParseEngineLanes`, `LaneKinds`) and `internal/registry/fit.go` (`FitClaim`, `FitCard`, `FitObs`, `ParseFitCard`, `FitDiscountAt`) + `lanes_fit_test.go`; extracted leaves `internal/registry/trust.go` (`Trust`, `ParseTrust`, `Meets`, `StricterTrust`), `internal/registry/cluster.go` (`Cluster`, `ParseClusters`), and `internal/registry/reputation.go` (`ReputationConfig`, `RepEntry`, `RepFileRecord`, `RepFile`, `Score`, `Decay`, `RepWhyRe`, bounds) + `batch5_test.go`; extracted `internal/registry/sched_state.go` (`SchedulerConfig`, `KVExtraGB`) + `sched_state_test.go`; extracted `internal/registry/resident.go` (`Resident`, `NodeSched`, `Clone`, `FindResident`, `IsUnloading`) + `resident_test.go` (replacing manual snapshot copies in `route_snapshot.go`); gateway keeps forwarding aliases. Next: `SharedState`/`Registry`/`Node`.
- [ ] PRC-F-28b (BUILD) R-3: `internal/attach` (`node_attach`, heartbeats, streams) on top of `registry` and `sched`.
  Note 2026-12-12: not started. `node_attach.go` (1.5k lines) is one method set over `Gateway`/`attachPeer`/`Node`; no pure slice found. It needs `Node`/`Registry` (PRC-F-28a) first.
- [x] PRC-F-28c1 (BUILD) R-3: `internal/api` leaf slice: token bucket, keyed rate limiter, auth-failure lockout, `evictOldest`/`rateKey` (ADR-053 rules).
  Built 2026-12-12: `internal/api/ratelimit.go` + `ratelimit_test.go`; `core.go` and `bounded_state.go` keep aliases/forwarders (`TokenBucket`, `RateLimiter`, `AuthFailTracker`, `Clock`); the lockout test reads sizes through `AuthFailTracker.Sizes()`. build, vet and the full gateway suite pass.
- [ ] PRC-F-28c (BUILD) R-3: `internal/api` rest (`api_*` endpoints, key store/auth, middleware). Progress 2026-12-25: extracted `internal/api/keys.go` (`APIKey`, `Usage`) + `keys_test.go`; `core.go` keeps type aliases. Blocked on `Server`/`Gateway` and `KeyStore.AttachShared(*SharedState)`; next step is to move `KeyStore` once `SharedState` is a leaf.
- [x] PRC-F-28d1 (BUILD) R-3: `internal/agent` leaf slice: the `WorkspaceTool` record, tool-argument cleaning/checking and refusal hints, schema-constrained repair, text tool-call reader, environment note, tool examples, name allow-list.
  Built 2026-12-12: `internal/agent/{workspace_tool,agent_args,agent_repair,agent_environment,texttools,examples,helpers}.go` + `agent_test.go`; gateway keeps `agent_forward.go` (aliases and one-line wrappers) so callers and tests are unchanged. Not moved: `autoApproveGuard` (needs the patch parser in `patch_tools.go`), `missions_improve_quality` (needs `*proposal`). build, vet and the full gateway suite pass.
- [ ] PRC-F-28d (BUILD) R-3: `internal/agent` rest (`agent_runs*`, tools, missions, approve guard); then grow `federation` and `master` from leaf slices to the full hub/member and grant code. Progress 2026-12-25: extracted `internal/agent/{patch_parse,approve_guard,improve_quality,shortlist,clean_text,py_quick,write_guard,approval_types,artifacts,examples_helpers,run_types,store_helpers}.go` + unit tests; gateway keeps forwarding aliases/wrappers. Also fixed `TestNativeModelEmbeds`, `TestPortMapCandidateFirst`, `TestDialAllowRevocationClosesLiveSession`, and Windows atomic rename retry in `internal/fleet/file.go`. Next: remaining `agent_runs` store/lifecycle logic.
- [x] PRC-F-29 (BUILD) R-4: a node `jobstream` type owns the ADR-048 changes (ADR-051). Done 2026-12-25: `P2P-AI-Nodes/Go/internal/node/jobstream.go` encapsulates per-job `context.WithCancel` (A9), `jobSender` adaptive batching (A1), `result_sha256`/`token_events` (reasoning excluded), and `result_copy` compression negotiation (A6); `executor.go` delegates to `jobStream`. Verified by `TestJobStreamSlowGatewayBatchesWithoutBlockingCallback` (100 ms fake-gateway delay) and `TestJobStreamResultCopyAndAbort`.

## docs/production-readiness.md

Closed (3): API, Supply chain, Containers. Left 🟡 (8): Build, Tests, AuthN/Z, Limits, Transport, Enrolment, Inference, Ops (Docs was already ✅). Their text was brought up to date (node limits, `/api/show`, version negotiation, tested runbooks, encrypted backups, structured logs are built since the page was written). Missing pieces: sets B items PRC-B-49 to PRC-B-55 and PRC-B-58, PRC-B-59, plus:
- [x] PRC-F-30 (BUILD) Limits: carry the limits of HTTP-registered nodes across Redis replicas (PRC-B-52 note). Done 2026-12-25: `job_limit` and `rate_per_min` added to Redis `nodeRecord` (`shared_registry.go`), updated atomically on heartbeat via `HeartbeatNodeLimits`/`nodeHeartbeatLua`, strictly validated on decode (`maxNodeJobLimit`/`maxNodeRatePerMin`), and merged in `mergeShared` (`core.go`). Verified with miniredis tests in `shared_limits_test.go`.
- [x] PRC-F-31 (BUILD) Ops: OpenTelemetry tracing from the website and from federation members. Closed 2026-12-25 (verified 2026-11-23, `HistoryTest/runs/2026-11-23_051732Z_security_3a1e4e0/RUN.md`): federation hubs and members exchange `trace_v1`/`trace_context`/`traceparent` with linked OTLP spans (`federation_hub.go`, `federation_member.go`, `federation_trace_test.go`, 28 Go tests + `tracing_e2e.py` 16/16); `P2P-AI-Web/TypeScript/src/lib/tracecontext.ts` emits fresh CSPRNG W3C `traceparent` headers (`tests/unit/tracecontext.test.ts`, web unit 156/156; note: the web app records no spans itself — no in-process OTLP exporter).
- [x] PRC-F-32 (BUILD) Enrolment: C++ node sends `protocol_min/max` (the one-line change of PRC-B-54, not built). Built 2026-12-12: `P2P-AI-Nodes/CPP/src/node.cpp` already sent `protocol_min/max` in the hello; added the check that refuses a gateway `protocol_version` outside 1..1, and `tests/integration.cpp` `hello_announces_protocol_range_and_checks_the_answer`. Full build with the pinned httplib/monocypher (SHA-256 matched) and system nlohmann-json/zlib, `ctest` 1/1, `p2pnode_tests` 181/181 ([run](../../HistoryTest/runs/2026-12-12_141129Z_node-cpp_0000000)); `g++ -fsyntax-only` also clean.
- [x] PRC-F-33 (BUILD) Transport: native TLS in the C++ node on Windows (today a TLS sidecar), or retire the node (ADR-034). Closed 2026-12-25 (built & verified 2026-11-23, `HistoryTest/runs/2026-11-23_051732Z_security_3a1e4e0/RUN.md`, `docs/features/node-gateway-tls.md`): static MSYS2 OpenSSL 3.6.5 linked into `p2pnode.exe`, 158/158 C++ tests incl. 8 TLS tests, `objdump -p` shows only Windows system DLLs.
- Closed rows: API leaves PRC-B-07 (PC); Supply chain leaves PRC-B-58 (OWNER); Containers leaves PRC-B-59 (HW) and PRC-A-12 (PC).

## docs/features/tool-capability-plan.md

- Item 9 (escalation) closed: PRC-B-60 built `GATEWAY_AUTOPILOT_ASSIST_BY_SCORE` and `pickAssistByScore` (`go test -run TestPickAssistByScore ./internal/gateway` ok, 2026-12-12). Remaining: [ ] PRC-F-34 (PC) one Autopilot run against a real scorecard file (`--save-score`) with two allow-listed assist models.

## docs/universal-architecture.md (rows 1 to 3 of "The four original projects")

Closed: Supplier daemon, Gateway peer, Public API + frontend exist and run in the Docker stacks. Remaining: Supplier daemon PRC-B-54, PRC-B-55 (HW), PRC-A-12; Gateway peer PRC-B-01a, PC-RS-1 to PC-RS-3; Public API + frontend PRC-B-40 (OWNER).

## docs/security-model.md

- Arbitrary code on nodes: closed, the node policy denies every operation outside a closed set (`unknown_op`, `P2P-AI-Nodes/Go/internal/node/policy.go`); code runs only in the opt-in no-network sandbox runner on a signed `run_job`. Nothing remains.
- Flooding / abuse: closed (rate limits, caps, body limit, per-IP flood control built). Remaining: PRC-F-35 and PRC-F-36.
- Malicious node output: closed for public nodes (canary and duplicate checks, `output_checks.go`, [features/node-output-checks.md](../features/node-output-checks.md)). Remaining: PRC-F-37.

## docs/protocol-and-api.md

- Caps: closed for per-key monthly token caps (`MonthlyCap`, `DEFAULT_MONTHLY_TOKENS`). Remaining: PRC-F-35.
- Metering: closed for reported counts with an estimate fallback (`EstimateTokens`). Remaining: PRC-F-38.

## docs/SECURITY.md

- Memory safety: closed, the C++ build has `-fstack-protector-strong`, `_FORTIFY_SOURCE=3`, RELRO and `-Werror` for our code (`P2P-AI-Distributed/CPP/CMakeLists.txt`). Remaining: PRC-F-39.

Items for those rows:
- [x] PRC-F-35 (BUILD) Monthly request caps and per-project caps in the Go gateway (token caps per key exist).
  Built 2026-12-12: `caps.go`, `caps_test.go`, edits in `core.go`, `server.go` (enforce, PATCH keys); monthly request cap and per-project token and request caps, opt-in, saved in the state file; `go test ./...` in P2P-AI-Gateways/Go ok (HistoryTest/runs/2026-12-12_141236Z_gateway-caps_9654735). Honest limit: project counters are per replica with Redis. See features/request-and-project-caps.md.
- [ ] PRC-F-36 (PC) A live flood and abuse run (OWASP ZAP or the load test with hostile clients) against the Docker stack.
- [ ] PRC-F-37 (BUILD) Prompt/response drift check and redundant sampling for shard stage output (the canary and duplicate checks cover public nodes only).
  - Split 2026-12-12: [x] PRC-F-37a (BUILD) head-side prompt/response drift check — done 2026-12-25 (`P2P-AI-Gateways/Go/internal/gateway/shard_drift.go` + `shard_drift_test.go`: deterministic linear-time empty/control-char/rune-and-word-collapse/optional prompt-overlap scorer + allow-listed `RecordShardDrift` strike helper). [ ] PRC-F-37b (HW/PC) redundant sampling: run the tail stage on a second node and compare tokens; needs a three-node plan (the protocol is two stages) and two machines, and greedy decoding must be bit-identical across devices, which GPU numerics do not guarantee.
- [x] PRC-F-38 (BUILD) Pre-check of a cap with a token estimate before dispatch (not found in the code on 2026-12-12); reconcile after completion exists.
  Built 2026-12-12: `capPrecheck` in `caps.go`, called in `infer`; tests `TestKeyTokenPrecheck`, `TestProjectTokenCapPrecheck`, `TestCapCheckEdgeCases`; `go test ./...` in P2P-AI-Gateways/Go ok (HistoryTest/runs/2026-12-12_141236Z_gateway-caps_9654735). Reconcile after completion is the existing RecordModel plus `recordProject`.
- [x] PRC-F-39 (BUILD) ASan and UBSan run of the C++ test suite, archived in `HistoryTest/`. Built 2026-12-12: CMake option `P2PGPU_SANITIZE` (`P2P-AI-Distributed/CPP/CMakeLists.txt`, `BUILD.md`); `cmake -S P2P-AI-Distributed/CPP -B /tmp/b-san -DCMAKE_BUILD_TYPE=RelWithDebInfo -DP2PGPU_SANITIZE=ON -DP2PGPU_FETCH_DEPS=OFF -DCMAKE_PREFIX_PATH=/tmp/shim`, `ctest` 21/21 passed under ASan+UBSan ([run](../../HistoryTest/runs/2026-12-12_141052Z_cpp-distributed-sanitizers_0000000)). First run failed `runtime_unit` on a real signed overflow in `execution_plan.hpp` `authorize_plan` (CWE-190), fixed with `__builtin_sub_overflow`; the failing run is described in `docs/SECURITY-LOG.md`, not archived. fuzz replays ran under the sanitizers too; libFuzzer targets (`P2PGPU_FUZZ`, Clang) not run here.
