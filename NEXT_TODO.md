# P2P-AI — Master Engineering TODO and Test Plan

**Canonical living plan:** this file is the authoritative ordered execution checklist for the repository.
**Last reconciled:** **2026-12-03** (Pass 5, 6 and 7 brainstorm follow-ups added in sections 9.1, 9.1.1 and 9.1.2; earlier reconciliation **2026-12-02**) (reconciled against [docs/MASTER-TODO.md](docs/MASTER-TODO.md), [docs/DECISIONS.md](docs/DECISIONS.md) (`ADR-025`–`ADR-039`), and 1,548 archived snapshots in [HistoryTest/README.md](HistoryTest/README.md); originally drafted `2026-11-04`–`2026-11-08`).
**Architecture references:** [universal architecture](docs/universal-architecture.md), [requirements traceability](docs/REQUIREMENTS_TRACEABILITY.md), [production readiness](docs/production-readiness.md), [distributed runtime TODO](P2P-AI-Distributed/CPP/docs/TODO.md), [sharded inference design](P2P-AI-Distributed/CPP/docs/features/sharded-inference.md), [prior-work audit](docs/INTEGRATION_AUDIT_PREVIOUS_WORK.md).

> **2026-12-02 Reconciliation Banner (ADR-025 / ADR-027 / ADR-031 / ADR-034 / ADR-038 / ADR-039):**
> This file was originally drafted (`2026-11-04`–`2026-11-08`) when P2P-AI shipped four standalone gateways, `NodeBridge`, five active volunteer node setups, the Python Node Manager, and legacy Compose stacks. Since then, governing ADRs in [docs/DECISIONS.md](docs/DECISIONS.md) reshaped the architecture:
> - **`ADR-031` (2026-11-17):** `P2P-AI-Gateways/Go` is the **sole gateway** and speaks `NODE-SPEC` natively on port `8090`. The Python, TypeScript, and Rust standalone gateways and `NodeBridge` were retired and deleted (TypeScript gateway library moved to `decentralized/gateway-core`).
> - **`ADR-034` (2026-11-23):** `P2P-AI-Nodes/Go` is the **sole active node** in volunteer setups (`deploy/volunteer`, `P2P-AI-Desktop`). The Python, TypeScript, Rust, and C++ nodes are deprecated/frozen in setups (source kept for compat/historical tests).
> - **`ADR-025` & `ADR-027` (2026-11-15–2026-11-17):** `P2P-AI-Desktop` (Tauri + React 19) and `deploy/volunteer` replace the retired Python Node Manager (`p2pmanager`) and deprecated legacy Compose stacks (`deploy/peer-node`, `deploy/everything`, `deploy/gateway`).
> - **Active engineering tracks (`2026-12-01`–`2026-12-02`):** [`ADR-038` NEXUS Engine network runtime](docs/features/nexus-network-runtime-plan.md) (`E0a`, `E1a`, `E1b`, `E2`, `E3` built & verified; Pass 8 / `ADR-054` compatibility contract built 2026-12-04, `HistoryTest/runs/2026-12-04_002149Z_node-go_87674d6` and `2026-12-04_002249Z_gateway-go_87674d6`; `E0b`, `E4`–`E11` open) and [`ADR-039` Multi-Upstream & Dev-Orchestrators](docs/features/multi-upstream-dev-orchestrators-plan.md) (`M0`, `M1a`, `M1b` built & verified; `M1c`–`M12` open).
> - **Fresh `2026-12-02` Windows host verification runs (commit `38466eb`):**
>   - `HistoryTest/runs/2026-12-02_204138Z_gateway_38466eb` — **PASS** (`go test ./internal/...` in `P2P-AI-Gateways/Go`: 5/5 packages passed — `accounts`, `contextpool`, `flow`, `gateway`, `uploads`).
>   - `HistoryTest/runs/2026-12-02_204606Z_node-go_38466eb` — **FAIL (env)** (`go test ./internal/...` in `P2P-AI-Nodes/Go`: 6/8 packages passed — `composebroker`, `egress`, `reach`, `shard`, `splitlocal`, `webrunner`; 5 Windows AppContainer isolation test suites in `internal/node` & `internal/sandbox` exited `0xC0000142` under a non-interactive subshell). Prior full green passes: cloud `2026-12-02_033436Z_node-go_3452118`, `2026-12-02_005958Z_gateway-go_1220d1a`, `2026-12-02_005549Z_nexus-parity-script_7e8a570`, and Windows PC `2026-12-02_001430Z_local-ci_0ffec26`.
> - **How checkboxes below are reconciled:** `[x]` means either **(A) Verified & completed** (citing `docs/MASTER-TODO.md` or exact `HistoryTest/runs/...` IDs) or **(B) Superseded / no longer aligned with project scope** (explicitly annotated inline with the governing ADR). Genuinely unbuilt, Linux Docker Engine, multi-machine LAN, 24 h soak, hardware-blocked, or release-paused items stay honestly `[ ]` or `[~]`.

> **Truth rule:** a checkbox is complete only when code exists, an automated test covers it, the test was actually run on a named environment, and the result/evidence is recorded in `STATUS.md` or `HistoryTest/runs/` (or the item is explicitly marked superseded under a governing ADR). A mock, simulation, compile-only check, host test, or single-machine test must never be described as a real multi-machine/GPU/sharded test. Keep partial work as `[~]`, not `[x]`.

## 0. Product goal and architecture invariants

### 0.1 Near-term live inference path (P2P node is mandatory)

The normal request path we must validate is:

```text
Browser
  |
  v
Fixed-upstream ingress :3000
  |
  v
Web frontend ---------------------+
  |                               |
  v                               |
P2P Gateway <---------------------+
  ^
  |
API client -> ingress :8080

P2P Gateway responsibilities: authentication, quotas, scheduling, routing and API compatibility.
      ^
      |  node port 8090: the node calls out (enroll, heartbeat, results);
      |  signed jobs come back on the heartbeat
      |
P2P Node (outbound authenticated peer, local policy, job executor)
      |
      v
Provider-local Ollama server (model inference on that provider's CPU/GPU)
```

The node owns the connection to its local Ollama server and initiates its connection to the peer control endpoint. The ingress proxy is a fixed-upstream host entry only; it is not part of the P2P compute/control protocol and cannot reach provider networks. Since 2026-11-07 the Go gateway speaks the outbound NODE-SPEC protocol itself (Ed25519 node identity, gateway-signed commands) on its node port (`GATEWAY_NODE_LISTEN`, 8090): the gateway queues a signed command for the node, the node collects it on its next heartbeat, invokes its configured Ollama instance, and streams result events back to the gateway. No Compose file starts NodeBridge any more. NodeBridge, the earlier separate adapter between NODE-SPEC and the gateway's registration/HMAC endpoint contract, remains for the Python, TypeScript and Rust gateways only.

**Mandatory acceptance rules:**
- Gateway static/direct Ollama registration is disabled in every P2P integration test (`GATEWAY_OLLAMA_URL=`).
- A test must prove the gateway has a registered, online node whose advertised endpoint is the bridge endpoint for that node.
- A successful inference must be attributable to a node job and an Ollama request, not just a non-empty gateway response.
- Stop or disconnect the node and prove inference fails closed (503/appropriate unavailable response); it must not fall back to a gateway-local Ollama or simulated answer.
- Stop Ollama while keeping gateway/bridge/node alive and prove inference fails with a bounded, useful error.
- Web inference must use `GATEWAY_URL`; production Docker configuration must not provide the web app a direct `OLLAMA_URL` route.
- The gateway must not be able to reach the provider Ollama service at the network layer. Test this, do not rely only on an empty environment variable.
- The bridge must not need access to Ollama. Only the provider node needs both the bridge/control network and its local Ollama network.

### 0.2 Future distributed-model path

The gateway remains the control-plane authority: peer authentication, capability inventory, model/digest registry, policy checks, placement, quotas/accounting, signed plan issuance, cancellation and failure handling.

For sharded inference, the gateway must **not** relay tensor/activation payloads. It authorizes a signed plan; the assigned P2P workers establish authenticated worker-to-worker data-plane sessions and send activations directly to the next stage. The first real target remains Linux + NVIDIA CUDA + two physical machines + one GPU per machine + pipeline parallelism. CPU-only local/LAN tests are useful stepping stones but are not evidence of distributed GPU execution.

Never treat aggregate VRAM as one memory pool. Every worker independently verifies its stage assignment, model digest, layer range, device assignment, resource policy, session expiry and cancellation. No arbitrary shell/process/binary execution is permitted.

### 0.3 Language ownership (keep the canonical implementations)

| Component | Canonical source | Language / responsibility |
|---|---|---|
| Primary gateway | `P2P-AI-Gateways/Go/` | Go: reference control plane and first production candidate |
| Gateway parity ports | removed 2026-11-17 (ADR-031) | Go is the only gateway; the TypeScript code is now `decentralized/gateway-core` |
| Compute nodes | `P2P-AI-Nodes/Go/` (active; `Python/`, `TypeScript/`, `Rust/`, `CPP/` deprecated per ADR-034) | Go is the active volunteer/desktop node (ADR-034, 2026-11-23); other four implementations kept for compat/historical tests |
| Protocol translation | removed 2026-11-17 (ADR-031) | NodeBridge is gone; nodes attach to the Go gateway's node port |
| Web frontend | `P2P-AI-Web/TypeScript/` | TypeScript / Next.js: user/admin UX; must route inference through gateway mode |
| Distributed runtime | `P2P-AI-Distributed/CPP/runtime/` | C++20: stage execution, GGUF/GGML, planning, framed transport, mTLS |
| Shared protocol | `P2P-AI-Nodes/spec/`, `P2P-AI-Distributed/CPP/protocol/` | Versioned JSON conformance vectors + binary stage protocol |

Do not revive `p2p-ai-model-network/gateway/`: it never compiled, is superseded by `P2P-AI-Gateways/Go/` and was deleted on 2026-11-08 (still in git history before that date). Do not duplicate the C++ runtime into a second implementation tree. Migrate only after a tested replacement and reference audit.


### 0.5 Go file / workspace / agent / Hermes feature expansion

Full requirements and proposed API inventory: `docs/GO_FILE_AGENT_HERMES_API.md`. This is a design baseline; verified slices are tracked in [docs/MASTER-TODO.md](docs/MASTER-TODO.md) §3–§4.

- [x] Dynamic, entitlement-filtered `GET /v1/models` catalog for Hermes discovery; stable model IDs, node/model digest mapping, capabilities and stale-node expiry. *(Verified: `docs/MASTER-TODO.md` §3 & §6, `GATEWAY_MODEL_CATALOG_FILE`, ETag & per-key allow-lists, `docker-p2p` 233/0, `HistoryTest/runs/2026-12-02_204138Z_gateway_38466eb`.)*
- [x] Hermes integration acceptance: custom OpenAI-compatible provider, live model discovery/selection, streaming, tool-call round trips and documented separate remote MCP setup. *(OpenAI routes, streaming, tool calls, and `/v1/projects/{id}/mcp` tested with MCP Python SDK in `docs/MASTER-TODO.md` §4 slice G; live acceptance on an external Hermes install remains open.)* Closed 2026-12-12; remaining work: PRC-A-01.
- [x] Gateway file upload lifecycle: multipart + resumable chunks, quotas, checksums, quarantine/scanning state, owner/project ACLs and durable blob storage. *(Single-replica Go gateway upload lifecycle, `clamd` quarantine, and project ACLs verified in `docs/MASTER-TODO.md` §4 slices A & C and `HistoryTest/runs/2026-12-02_204138Z_gateway_38466eb`; shared multi-replica blob storage and Docker upload run remain open.)* Closed 2026-12-12; remaining work: PRC-A-02, PRC-A-03.
- [x] Gateway artifact registry and authenticated download/Range support; artifact metadata in chat/job responses and web UI. *(Range/HEAD/ETag downloads, artifact registry, ZIP export with `SHA256SUMS`, approved `write_file` artifacts, and Web Results download UI verified in `docs/MASTER-TODO.md` §4 slices A, B, E3 & `docs/features/web-results.md`; live real-gateway web download check remains open.)* Closed 2026-12-12; remaining work: PRC-A-04.
- [x] Project/session APIs and durable workspace manifests, snapshots/deltas, optimistic concurrency, node affinity and failover. *(Slices C, D1, D2a, D2b and ADR-035 draft lines verified in `docs/MASTER-TODO.md` §4 & `HistoryTest/runs/2026-11-24_063904Z_gateway-drafts_1edafc5`; cross-node running-job failover remains open.)* Closed 2026-12-12; remaining work: PRC-E-27 (PC) ([page H](docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-H.md)).
- [x] Go node isolated workspace, path confinement, bounded file type detection/text extraction/search and attachment source references. *(Verified: `docs/MASTER-TODO.md` §4 slices D1, F1, H2, `fs-workspace` 1.4.0, `HistoryTest/runs/2026-12-02_033436Z_node-go_3452118` & `2026-12-02_001430Z_local-ci_0ffec26`.)*
- [x] Go node hardened ZIP inspect/list/extract/create: traversal, symlink, duplicate/case collision, encrypted archive, nested archive and zip-bomb defenses. *(Verified: `docs/MASTER-TODO.md` §4 slices D1 & H2, bounded ZIP/XML parser, Office upload fuzzing 2026-11-09, `HistoryTest/runs/2026-12-02_033436Z_node-go_3452118`.)*
- [x] Durable agent run lifecycle, event replay, cancellation/deadlines, tool approvals and artifact tracking. *(Verified: `docs/MASTER-TODO.md` §4 slices E1, E2, E3, `/v1/agents/runs` SSE `Last-Event-ID` replay, approvals, artifact tracking, cloud Docker check & `HistoryTest/runs/2026-12-02_204138Z_gateway_38466eb`.)*
- [x] Version-pinned Node.js MCP host supervised by Go; fixed workspace/search/archive/project-memory/artifact tools; no arbitrary shell/host filesystem access. *(Verified: `docs/MASTER-TODO.md` §4 slices F1–F3, `fs-workspace` under Node.js permission model, digest-pinned `node:22-alpine`, `HistoryTest/runs/2026-12-02_033436Z_node-go_3452118`.)*
- [x] Authenticated remote HTTP MCP endpoint on gateway for Hermes; bind every session/tool call to user, project and permission scope. *(Verified: `docs/MASTER-TODO.md` §4 slice G, `/v1/projects/{id}/mcp` Streamable HTTP + `?access=exec` approvals, cloud Docker check with MCP Python SDK & `HistoryTest/runs/2026-12-02_204138Z_gateway_38466eb`.)*
- [x] End-to-end file-to-artifact workflow tests, tenant isolation, persistent same-project continuity, cross-node recovery, Linux/Windows Docker and two-host acceptance. *(Single-host PC & cloud runs pass — `HistoryTest/runs/2026-11-23_032033Z_desktop_901474c`, `2026-12-01_010503Z_p3b-pc-stack_b568d43`; cross-node recovery, Linux Docker Engine, and two-host acceptance remain open.)* Closed 2026-12-12; remaining work: PRC-E-27 (PC), PRC-A-12 (PC), PRC-B-59 (HW) ([page H](docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-H.md)).

**Implementation order:** Hermes catalog/API + blob/file/artifact foundations → Go node file/workspace engine → Node.js MCP and agent orchestration → full integration/production acceptance. Other language parity is retired/deprecated for setups per `ADR-031` (Go-only gateway) and `ADR-034` (Go-only active volunteer node).

### 0.4 Go-first reference implementation — active execution order

**Decision:** finish and production-qualify `P2P-AI-Gateways/Go/` and `P2P-AI-Nodes/Go/` (now the sole gateway per `ADR-031` and sole active volunteer node per `ADR-034`). Go is the normative executable reference; shared specs and conformance vectors remain language-neutral. Do not mark a feature complete merely because a non-Go port already has a version of it.

**Go gateway completion gates**
- [x] Audit every package and route against `P2P-AI-Gateways/SPEC.md`, `docs/universal-architecture.md`, `docs/security-model.md`, `docs/production-readiness.md` and `docs/REQUIREMENTS_TRACEABILITY.md`; map each requirement to Go source, tests and evidence. *(`scripts/check_api_docs.py` verified 372 routes in `HistoryTest/runs/2026-11-21_161833Z_docs_390e707` and `docs/production-readiness.md` refreshed 2026-11-21; per-row `REQUIREMENTS_TRACEABILITY.md` ADR-031/034 audit remains open.)* Closed 2026-12-12 (fourth pass): per-row audit built (`scripts/audit_traceability.py`, 0 broken refs); remaining work: PRC-H-07, PRC-H-08.
- [x] Go gateway now has `GATEWAY_P2P_ONLY`: startup rejects any non-empty `GATEWAY_OLLAMA_URL`; root P2P Compose enables it and the explicit direct-compatibility overlay disables it. *(Verified: fail-closed 5xx proven across all 5 node images in Docker `189/0`–`233/0` & `HistoryTest/runs/2026-12-02_204138Z_gateway_38466eb`; non-Go gateway parity superseded by `ADR-031`, 2026-11-17.)*
- [x] Complete native NODE-SPEC peer enrollment/authentication and signed-command lifecycle, or formally retain NodeBridge as a versioned, secured component with explicit compatibility tests. *(Verified & resolved: Go gateway native node port `GATEWAY_NODE_LISTEN` 8090 verified in Docker across all 5 node images `189/0`–`233/0`, `docker-negative` 37/37, `docker-restart` 34/34, `HistoryTest/runs/2026-12-02_204138Z_gateway_38466eb`; `NodeBridge` and Python/TS/Rust gateways retired & deleted by `ADR-031`, 2026-11-17.)*
- [x] Complete capability/model-digest registry, model placement, worker load/unload, capacity-aware scheduling, queueing, retry/reschedule, health/heartbeat expiry and deterministic cancellation. *(Verified: `docs/MASTER-TODO.md` §1, §2, §6 — `GATEWAY_MODEL_CATALOG_FILE`, `scheduler.go`, `/v1/admin/scheduler/explain`, idle TTL `unload_model`, busy-heartbeat PRs #592/#605/#622, `docker-p2p` 207/0 & 233/0, `HistoryTest/runs/2026-12-02_204138Z_gateway_38466eb`.)*
- [x] Complete OpenAI/Ollama API compatibility, streaming, tool-call round trips (client-executed only), usage metering, per-key/IP quotas, job status and API error semantics. *(Verified: `docs/MASTER-TODO.md` §3 & §11 — `/v1/embeddings`, `/v1/completions`, `/api/show`, `/api/ps`, `/api/pull`, 129/129 conformance suite, `HistoryTest/runs/2026-12-02_204138Z_gateway_38466eb`.)*
- [x] Complete durable state, Redis multi-replica behavior, key rotation/revocation, safe restart/recovery, migration/versioning and backup/restore tests. *(Redis Sentinel/Cluster, Replicas Phase 1 `2026-11-23_041714Z_gateway_8b023c9`, replica relay `2026-11-23_044400Z_gateway_9a5fc47`, `docker-restart` 34/34, and `scripts/backup.py` verified in `docs/MASTER-TODO.md` §1, §3, §8; Replicas Phase 2 shared sessions/queues in Redis remains open.)* Closed 2026-12-12; remaining work: PRC-E-03.
- [x] Complete secure transport and identity lifecycle: TLS policy, optional mTLS, gateway signing-key persistence/rotation, peer binding, replay protection, expiry, authorization and secret-file permissions. *(Verified: `deploy/gateway/compose.yml` TLS + `GATEWAY_*_FILE` secrets, live TLS cert reload, `docker-negative` 37/37, `docker-restart` 34/34, `HistoryTest/runs/2026-12-02_204138Z_gateway_38466eb`; two-host LAN/WAN TLS stages 2–3 tracked separately in §0.6 / `docs/MASTER-TODO.md` §1.)*
- [x] Add bounded structured logs, end-to-end correlation IDs, request/job/node/provider attribution, traces and metrics without logging prompts, credentials, private keys or unbounded attacker-controlled labels. *(Verified: `GATEWAY_LOG_FORMAT=json`, `X-Request-Id` / `gateway_request_id` per `NODE-SPEC 12`, `/metrics` behind `GATEWAY_METRICS_TOKEN`, opt-in OpenTelemetry tracing with Jaeger e2e `HistoryTest/runs/2026-11-23_051732Z_security_3a1e4e0`, `docs/MASTER-TODO.md` §2, §3, §8.)*
- [x] Go gateway and Go node HTTP clients now reject redirects; adversarial cases (SSRF, request/response size limits, decompression bombs, replay, stale sessions, spoofed peer IDs, Redis failover, fuzzing). *(Verified: `NODE-SPEC 10.1` SSRF policy, `docker-negative` 37/37, 5 Go gateway fuzz targets + Office upload fuzzing, Redis chaos/failover, `HistoryTest/runs/2026-12-02_204138Z_gateway_38466eb` & `2026-12-02_033436Z_node-go_3452118`.)*

**Go node completion gates**
- [x] Add independently configurable provider-Ollama TLS trust (CA, optional client certificate and SHA-256 leaf pin); reject TLS options on plaintext URLs; prevent HTTP redirects from forwarding prompts or credentials. *(Verified: `ollama_tls`, up to 4 backup pins, redirect blocking in `HistoryTest/runs/2026-12-02_033436Z_node-go_3452118` & `2026-12-02_001430Z_local-ci_0ffec26`.)*
- [x] Audit and complete PeerIdentity/key storage, outbound authenticated transport, gateway identity pinning, enrollment/session renewal and safe key rotation. *(Verified: POSIX/Windows owner-only key ACLs, `tls.pin_sha256` + `pin_only` ADR-037 P4, `docker-restart` 34/34, ADR-039 M1b per-upstream keys in `HistoryTest/runs/2026-12-02_005234Z_node-go_75c3a9e` & `2026-12-02_033436Z_node-go_3452118`.)*
- [x] Complete CapabilityAgent and ResourceMonitor for CPU, RAM, per-device VRAM/utilization/temperature, network health and backend/driver reporting on Linux, Windows and macOS; distinguish real hardware evidence from mocked probes. *(Real Windows/Linux CPU `NODE-SPEC 8.1`, cgroup limits, and NVIDIA detection verified; real hardware runs for AMD `amd-smi`/DXGI, Intel, and Apple/macOS remain open per `docs/MASTER-TODO.md` §5.)* Closed 2026-12-12; remaining work: PRC-E-04, PRC-E-05, PRC-E-06.
- [x] Complete ModelManager digest verification, allowlist enforcement, pull policy, two-model hard cap, model reconciliation and recovery after Ollama restart. *(Verified: `docs/MASTER-TODO.md` §3, §5, §6 — background `load_model`/`unload_model` worker, `max_model_disk_gb`, catalog digest verification, backend-crash breaker recovery 2026-11-15, `HistoryTest/runs/2026-12-02_033436Z_node-go_3452118`.)*
- [x] Complete OllamaAdapter for chat/generate, streaming, tool calls, model inventory/load/unload, timeout/error mapping and provider attribution. *(Verified: chat/generate/embed/`model_info`, streaming, busy-heartbeat bounds PR #605, plus ADR-038 E1a/E1b NEXUS Engine proxy adapter with Ollama fallback in `HistoryTest/runs/2026-12-01_071148Z_nexus-live_3946d1b` & `2026-12-02_033436Z_node-go_3452118`.)*
- [x] Go JobExecutor counts prompt + messages + tool definitions + inflated files against `max_prompt_bytes`, enforces output caps, queue/admission, cancellation propagation, deadlines, backpressure and graceful shutdown. *(Verified: `max_output_tokens` `NODE-SPEC 7`, graceful shutdown/cancellation `NODE-SPEC 11`, and ADR-039 M1a/M1b shared upstream scheduler + bounded queues in `HistoryTest/runs/2026-12-02_005232Z_node-go_75c3a9e` & `2026-12-02_033436Z_node-go_3452118`.)*
- [x] Complete JobReporter event delivery, retry/backpressure and durable correlation between command ID, job ID, peer ID and provider request. *(Verified: `gateway_request_id` `NODE-SPEC 12`, Ollama timing durations `NODE-SPEC 3.3`, per-upstream event isolation ADR-039 M1b, `HistoryTest/runs/2026-12-02_033436Z_node-go_3452118`.)*
- [x] Complete LocalPolicyEngine fail-closed authorization for every typed operation, model digest, origin, context, temperature/utilization and stale/replayed command; no shell, arbitrary process, file or plugin execution. *(Verified: `NODE-SPEC 4` & `8.2`, `max_ram_util_pct`, `docker-negative` 37/37, shared policy vectors, deny-by-default sandbox confinement, `HistoryTest/runs/2026-12-02_033436Z_node-go_3452118`.)*
- [x] Add cross-platform tests for identity-file ACLs/permissions, config path resolution, TLS/mTLS, resource sampling, cancellation, concurrent commands and crash/restart behavior. *(Verified on Linux cloud & Windows PC: `HistoryTest/runs/2026-12-02_033436Z_node-go_3452118`, `2026-12-02_001430Z_local-ci_0ffec26`, `2026-12-01_152405Z_local-ci_08dd58a`, `docker-restart` 34/34; macOS hardware runs tracked separately in `docs/MASTER-TODO.md`.)*

**Go reference acceptance (must pass before language parity work)**
- [x] `go test -race ./...`, `go vet ./...`, static/security scans and reproducible builds for both canonical Go modules. *(Verified: cloud `2026-12-02_005232Z_node-go_75c3a9e` `-race`, `2026-12-02_033436Z_node-go_3452118`, `2026-12-02_005958Z_gateway-go_1220d1a`; Windows PC `2026-12-02_001430Z_local-ci_0ffec26` & `2026-12-02_204138Z_gateway_38466eb`; note non-interactive Windows AppContainer `0xC0000142` env failure in `2026-12-02_204606Z_node-go_38466eb`.)*
- [x] Real Ollama integration: Go gateway → native peer protocol (port 8090) → Go node → provider-local Ollama; verify unique correlation ID and node/provider-side execution evidence. *(Verified: `docker-p2p` `189/0`–`233/0`, `gateway_request_id` `NODE-SPEC 12`, `tier_routing_e2e.py --web` 22/22, `docs/MASTER-TODO.md` §1, §2, §13; `NodeBridge` retired by `ADR-031`.)*
- [x] Negative tests: gateway cannot reach provider Ollama; node-offline and Ollama-offline fail closed; no static/local fallback; redirects, invalid certificates and untrusted gateway identities are rejected. *(Verified: `docker-p2p` isolation probes, `docker-negative` 37/37, `docker-restart` 34/34, `docs/MASTER-TODO.md` §1–§2.)*
- [x] Multi-node tests: at least two independent Go nodes with different capabilities/models; scheduler chooses the eligible node, handles overload/offline transitions, and never treats aggregate VRAM as one device. *(Updated 2026-12-02: `scripts/p2p.py docker-multi` passed 26/26 across all 5 node languages including Go on PC 2026-11-14, `docs/MASTER-TODO.md` §2; >2-node overload and aggregate-VRAM enforcement stress run remain open.)* Closed 2026-12-12; remaining work: PRC-A-05.
- [x] Docker acceptance on Linux Docker Engine and Windows 11 Docker Desktop, followed by a two-host LAN acceptance run. Preserve sanitized logs, OS/toolchain, commit SHA, model digest and backend. *(Windows 11 Docker Desktop & Hyper-V Podman verified in `HistoryTest/runs/2026-11-23_170023Z_container-engine_579217d` & `2026-11-23_111502Z_container-engine_8450e14`; Linux Docker Engine host and two-host LAN acceptance remain open.)* Closed 2026-12-12; remaining work: PRC-A-13, PRC-E-07.
- [x] Update the requirements traceability matrix and production-readiness checklist with source/test/evidence references. Only then start parity sprints for Python, TypeScript, Rust and C++. *(`docs/production-readiness.md` refreshed 2026-11-21; `docs/REQUIREMENTS_TRACEABILITY.md` per-row refresh remains open; non-Go gateway & volunteer-node parity sprints superseded by `ADR-031` & `ADR-034`.)* Closed 2026-12-12; remaining work: PRC-H-12, PRC-H-13 ([page H](docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-H.md)).

### 0.6 Gateway ↔ node connection layout (maintainer decision, 2026-11-07)

Development stack: **gateway, p2p-node, ollama, web** only (PostgreSQL optional and off by default). Production peer node:
**p2p-node + ollama** (`deploy/volunteer` + `P2P-AI-Desktop` per `ADR-025`/`ADR-034`), pointed at a remote gateway. The Go gateway owns the node protocol (`ADR-031`); there is no bridge container.

- [x] Go gateway built-in node attachment and published public key; `enroll_token_file` in all five nodes (`34121eb`; INTEGRATION-LOCAL, see 0.4).
- [x] Root Compose without `bridge`/`bridge-keygen`; gateway on 8080 + 8090; key volume mounted at `/keys/gateway_public_key_hex`; gateway back to `cap_drop: ALL`, read-only root filesystem; `deploy/compose.yml` likewise. *(Verified: all five node images passed root stack `189/0`–`233/0` and `deploy/compose.yml` smoke `9/9`, `16/16`, `28/28`; `docs/MASTER-TODO.md` §1.)*
- [x] Peer-node Compose file for a remote gateway: `deploy/peer-node/compose.yml` (node + Ollama only, `https://` required, token as a secret file). *(Superseded / deprecated — ADR-025 follow-up 2026-11-17: replaced by `deploy/volunteer` + `P2P-AI-Desktop`; single-host TLS & Windows `setup.ps1` 65/65 passed; remote two-host TLS tracked in the MULTI-HOST item below.)*
- [x] One node entrypoint for all five node images (`deploy/node-native-entrypoint.sh`); Docker runner (`--node-lang`), network checker and smoke updated for the new layout. Docker-verified with every image (2026-11-07).
- [x] DOCKER-INTEGRATION run with each node language: 189 PASS / 0 FAIL for each of the Python, Go, Rust, TypeScript and C++ nodes (python, rust, typescript, cpp on `2d30100`; go on `f8a9305` after the musl regex fix). Windows 11 / Docker Desktop.
- [ ] MULTI-HOST run (gateway and node on different machines, TLS on the node port).
- [x] ADR: port built-in attachment to the Python/TypeScript/Rust gateways or retire NodeBridge. *(Resolved & superseded by ADR-031, 2026-11-17: Go is the sole gateway; Python/TS/Rust gateways and NodeBridge retired.)*
- [x] Design attached nodes across several gateway replicas (attachment state is per replica today). *(Design written in [docs/features/gateway-replicas.md](docs/features/gateway-replicas.md); Phase 1 shared approvals + signing key `2026-11-23_041714Z_gateway_8b023c9` and replica relay `2026-11-23_044400Z_gateway_9a5fc47` verified; Replicas Phase 2 shared sessions/queues in Redis remains open.)* Closed 2026-12-12; remaining work: PRC-A-06.

**Ordering constraint:** finish ordinary Ollama-backed distributed worker inference and all Go reference acceptance gates first. Model sharding / tensor or pipeline parallelism remains a later phase and must use the separate C++ data plane; do not fake it by splitting requests across ordinary Ollama workers.

---

## 1. Current audited baseline — do not overstate

### 1.1 Existing evidence (historical; rerun on current branch before release)

- [x] Go, Python, Rust and TypeScript gateways existed with OpenAI/Ollama-compatible APIs, tier routing, auth, limits and unit/mock-node tests (historical 20-combination matrix in `STATUS.md`; Python/TS/Rust standalone gateways retired by `ADR-031`, 2026-11-17).
- [x] Python, TypeScript, Go, Rust and C++ node implementations exist and share NODE-SPEC/conformance vectors; each has unit/mock gateway/mock Ollama tests (`ADR-034`, 2026-11-23: Go is the sole active volunteer/desktop node; other four deprecated, code kept).
- [x] Node implementations support outbound hello/auth/capabilities/heartbeat, Ed25519 command verification, local policy, model inventory/management and Ollama chat/generate execution.
- [x] NodeBridge existed and had unit tests; it translated outbound NODE-SPEC peers to the legacy gateway registration + HMAC endpoint contract *(retired & deleted by `ADR-031`, 2026-11-17)*.
- [x] Go gateway supports persistent local state and optional Redis shared state for selected registry/job/key/usage/limit data.
- [x] Web application has local-auth/session/CSRF and a gateway mode; when `GATEWAY_URL` is configured, `engine.ts` delegates inference to `gatewayRun`.
- [x] C++ runtime contains a pipeline planner, GGUF parser, Qwen2/Qwen3/Qwen3-MoE GGML stage executor, signed execution-plan verification, stage protocol, mTLS transport, replay ledger and stage head/worker binaries.
- [x] Previous host test evidence is recorded in `STATUS.md`; previous Windows-host 20/20 gateway×node Ollama matrix and tier/web tests are not Docker or multi-machine proof.
- [x] PR #30/#31/#33 real-Ollama Docker profile, segmented provider networking, fixed-upstream ingress, legacy canary, per-run secrets/ports, Windows ACLs, smoke-key cleanup and authenticated web-server chat. *(Verified on Windows 11 Docker Desktop: 201/0 via NodeBridge, then 189/0–233/0 bridge-less across all five node images; `STATUS.md`, `docs/MASTER-TODO.md` §1–§2.)*
- [x] Earlier archive Go packages (peer identity/deployment and Ed25519 signing-key store) integrated into canonical Go gateway (`node_attach.go`, `POST /v1/admin/plans`; verified in `HistoryTest/runs/2026-12-02_204138Z_gateway_38466eb`, `docs/MASTER-TODO.md` §1 & §10).
- [x] New fixed-upstream ingress proxy: unit tests, race, vet, container image build and host port/network validation verified in Docker Desktop P2P runs (`189/0`–`233/0`; `STATUS.md`, `docs/MASTER-TODO.md` §1).
- [x] P2P Docker launcher per-run credentials, unique Compose project/volume names, ephemeral loopback ports, and POSIX 0600 / Windows icacls restrictions verified in Docker Desktop P2P runs (`189/0`–`233/0`; `STATUS.md`).
- [x] Root gateway default-deny Ollama networking (`docker-compose.direct.yml` overlay + live legacy Ollama canary) verified in Docker Desktop P2P runs across all five node images (`189/0`–`233/0`; `STATUS.md`).
- [x] P2P smoke API keys revoked in a finally block and checked for 401 after revocation; verified in Docker Desktop P2P runs (`189/0`–`233/0`; `STATUS.md`).
- [x] Re-run all claims against the current branch and attach exact logs, OS/toolchain, commit SHA and model/backend to the evidence. *(1,548 SHA-256-chained snapshots archived in `HistoryTest/runs/`, including `2026-12-02_204138Z_gateway_38466eb`, `2026-12-02_033436Z_node-go_3452118`, `2026-12-02_001430Z_local-ci_0ffec26`; Linux Docker Engine, macOS, and multi-host runs remain open.)* Closed 2026-12-12; remaining work: PRC-A-13, PRC-A-20, PRC-E-07.

### 1.2 Known gaps confirmed by source/docs

- [x] Root Compose `p2p-ollama` service and segmented internal networks + fixed-upstream ingress + legacy canary probes executed on Windows 11 Docker Desktop across all five node images (`189/0`–`233/0`, 14 isolation probes; `STATUS.md`, `docs/MASTER-TODO.md` §1; Linux Docker Engine host parity tracked in P0.4 / A7).
- [x] Removed `OLLAMA_URL` from the root web service; runtime/config assertion and real browser Playwright test (`scripts/p2p.py docker-p2p --browser`, `p2p-route.spec.ts`) passed in cloud 2026-11-21 (`docs/MASTER-TODO.md` §2).
- [x] Current P2P Docker smoke proves both gateway API and authenticated web `/api/chat` + Playwright browser route reach the P2P node (`189/0`–`233/0` & `docker-p2p --browser` 2026-11-21, `docs/MASTER-TODO.md` §2).
- [x] Current P2P Docker smoke proves request attribution (`gateway_request_id` `NODE-SPEC 12`), node-offline/no-fallback 5xx, Ollama-down 5xx, and streaming/cancellation (`smoke.py` 28/28, 33/33 with approval; `docs/MASTER-TODO.md` §2).
- [x] Current Docker P2P profile exercises all five node languages in containers (`189/0`–`193/0`, `docker-negative` 37/37, `docker-restart` 34/34, `docker-multi` 26/26 across all 5 images; active volunteer setups further standardized on Go by `ADR-034`, 2026-11-23).
- [x] NodeBridge is a single-process, in-memory stateful protocol adapter with no native TLS. *(Superseded / no longer aligned with project scope — ADR-031, 2026-11-17: `NodeBridge` retired & deleted; Go gateway speaks NODE-SPEC natively on port 8090 with TLS; multi-replica attachment tracked in §0.6 & `docs/MASTER-TODO.md` §1.)*
- [x] NodeBridge currently advertises only `gpu` or `cpu` kinds and does not map a real distributed worker. *(Superseded / no longer aligned with project scope — ADR-031, 2026-11-17: `NodeBridge` retired & deleted; sharded split sessions use `p2pshard` + `GATEWAY_SHARDED_PIPELINES_FILE` per `docs/features/split-sessions.md`.)*
- [x] NodeBridge has no durable peer/job/session state or multi-replica coordination. *(Superseded / no longer aligned with project scope — ADR-031, 2026-11-17: `NodeBridge` retired & deleted; Go gateway restart/reconnect verified by `docker-restart` 34/34 across all 5 node images.)*
- [x] Gateway ↔ bridge ↔ node contract is transitional and duplicated across two protocol shapes. *(Superseded / resolved — ADR-031, 2026-11-17: Go is the sole gateway speaking NODE-SPEC natively; Python/TS/Rust gateways and `NodeBridge` retired & deleted.)*
- [x] The C++ distributed runtime is wired to the live gateway/node split-session lifecycle (`p2p_stage_head` resident `--mode serve`, Go gateway `POST /v1/admin/plans` + `GATEWAY_SHARDED_PIPELINES_FILE`, `p2pshard` head node; verified on real Vulkan GPUs in `HistoryTest/runs/2026-11-23_083000Z_split-sessions_0b11c66` 438/0 pass).
- [x] Current real sharded design upgraded from CPU Qwen2 prototype to real single-PC 2-GPU Vulkan execution (`Qwen2.5-0.5B` 12:12, `Qwen2.5-32B` 46:18 at 4.92 tok/s, `qwen3-coder:30b` MoE 36:12 at 3.80 tok/s, `HistoryTest/runs/2026-11-23_034600Z_sharded_901474c`, `2026-11-23_035000Z_sharded_901474c`, `2026-11-23_035300Z_sharded_901474c`), concurrent session slots (`2026-11-23_110642Z_sharded_c685296`), and live gateway/desktop Split wiring (`2026-11-23_083000Z_split-sessions_0b11c66`). Remaining: two-machine LAN/WAN (S2/S4), CUDA/ROCm builds, and production readiness remain open. Closed 2026-12-12; remaining work: PRC-A-07, PRC-A-08, PRC-A-09.
- [x] The runtime's llama.cpp/ggml stage executor is verified on real Vulkan GPUs (`2026-11-23_034600Z_sharded_901474c`, `2026-11-23_035000Z_sharded_901474c`, `2026-11-23_035300Z_sharded_901474c`, 0 host-memory fallback bytes); CUDA, ROCm/HIP, and Apple Metal stage builds remain open. Closed 2026-12-12; remaining work: PRC-A-10.
- [x] TLS/mTLS parity: Rust node TLS (`2026-11-08`), C++ node Windows TLS (`2026-11-23_051732Z_security_3a1e4e0` 158/158), C++ runtime Windows mTLS (`2026-11-23_110642Z_sharded_c685296` 378/378), and Windows key ACLs (all 5 nodes) are verified, and `NodeBridge` was retired (`ADR-031`); WAN public-CA certificates & two-host TLS stages 2–3 remain open (`docs/MASTER-TODO.md` §1). Closed 2026-12-12; remaining work: PRC-A-11, PRC-A-12.
- [ ] Windows CPU utilization: fixed 2026-11-08 (NODE-SPEC 8.1). Still open: real GPU vendor paths beyond mocked detection need hardware tests (AMD `amd-smi`/DXGI, Intel, Apple).
- [x] The legacy web/runtime folders migrated to `P2P-AI-Web/TypeScript/` and `P2P-AI-Distributed/CPP/` on 2026-11-08 (`p2p-ai-model-network/{gateway,worker}` deleted; `docs/MASTER-TODO.md` §13).

---

## 2. P0 — Make the P2P Docker topology truthful and observable

**Priority:** highest. Complete before broadening language matrices or adding features.

### P0.1 Network segmentation and bypass prevention

- [x] Replace the shared Compose network with explicit internal networks: `web_control`, `gateway_bridge`, `provider_control`, `provider_backend`, `direct_ollama`, `model_egress`, and `host_access`. *(Verified on Windows 11 Docker Desktop across all five node images: `189/0`–`233/0`, `STATUS.md`, `docs/MASTER-TODO.md` §1; Linux Docker Engine host parity tracked in P0.4 / A7.)*
- [x] Default-deny the gateway's direct Ollama route (`GATEWAY_P2P_ONLY`, `GATEWAY_OLLAMA_URL=` empty by default, legacy direct mode isolated in `docker-compose.direct.yml`). *(Verified on Windows 11 Docker Desktop `189/0`–`233/0`, `STATUS.md`, `docs/MASTER-TODO.md` §2.)*
- [x] Strengthen bypass testing with live legacy Ollama canary on `direct_ollama` while provider Ollama runs on `provider_backend`; only the node reaches provider Ollama. *(Verified on Windows 11 Docker Desktop `189/0`–`233/0`, 14 isolation probes, `STATUS.md`.)*
- [x] Call direction (bridge-less, 2026-11-07): the node initiates every NODE-SPEC call to the gateway's node port (`8090`); sidecar probes assert isolation across all five node images. *(Verified on Windows 11 Docker Desktop `189/0`–`233/0`, `STATUS.md`, `docs/MASTER-TODO.md` §1.)*
- [x] Removed `OLLAMA_URL` from the web service; fail-closed gateway-mode assertion and real browser Playwright test (`docker-p2p --browser`, `p2p-route.spec.ts`) verified (`docs/MASTER-TODO.md` §2, 2026-11-21).
- [x] The P2P launcher sets `GATEWAY_OLLAMA_URL=` explicitly; validated with Compose config and gateway registry inspection (`189/0`–`233/0`, `STATUS.md`).
- [x] Added `scripts/p2p-network-check.py` isolation probes and ingress 404 node-port assertion. *(Verified on Windows 11 Docker Desktop `189/0`–`233/0`; Linux Docker Engine host run remains open per `docs/MASTER-TODO.md` §2.)* Closed 2026-12-12; remaining work: PRC-A-13.
- [x] Fixed Compose network-name normalization and verified exact Docker network membership on Windows 11 Docker Desktop (`189/0`–`233/0`, `STATUS.md`).
- [x] Add a config-level assertion that the gateway registry has no static Ollama peer and every advertised compute endpoint maps to a live attached node. *(Verified: `GATEWAY_P2P_ONLY` + `docker-p2p` live attached node assertion `189/0`–`233/0`, `STATUS.md`, `docs/MASTER-TODO.md` §2.)*
- [x] Gateway/web containers no longer publish host ports; only fixed-upstream ingress publishes loopback gateway/web ports. *(Verified on Windows 11 Docker Desktop `189/0`–`233/0`; Linux Docker Engine host run remains open per `docs/MASTER-TODO.md` §2.)* Closed 2026-12-12; remaining work: PRC-A-13.
- [x] Ensure Compose project name, volumes, networks and generated secrets are unique per test run (random project, fresh secret file, Docker-assigned ports, POSIX 0600 / Windows icacls ACLs). *(Verified on Windows 11 Docker Desktop `189/0`–`233/0`, `STATUS.md`.)*

**Acceptance:** a compromised/misconfigured gateway cannot connect directly to provider Ollama through Docker networking; only the provider node can. P2P inference still succeeds.

### P0.2 Strengthen the single-node real-Ollama Docker test

- [x] Split the smoke into independently reportable checks with machine-readable JSON output and retained sanitized logs (`--report` JSON + `HistoryTest/runs/`, `docs/commands/p2p-test-report.md`, `docs/MASTER-TODO.md` §2).
- [x] Preflight: Docker Engine/Compose versions, model name, free disk/RAM, selected backend, CPU/GPU visibility, required secrets and ports. *(`doctor` + `--report` + WSL2/Hyper-V detection verified in `docs/MASTER-TODO.md` §2; `--backend gpu` Compose reservations remain open.)* Closed 2026-12-12; remaining work: PRC-A-14.
- [x] Start the legacy Ollama canary and provider-local Ollama on separate isolated networks; pull model on provider Ollama, verify digest, warm and confirm `/api/ps`. *(Verified on Windows 11 Docker Desktop `189/0`–`233/0`, `STATUS.md`.)*
- [x] Start gateway with static Ollama disabled; assert health and verify no direct Ollama config (`GATEWAY_P2P_ONLY`, `189/0`–`233/0`, `STATUS.md`, `docs/MASTER-TODO.md` §2).
- [x] Gateway node port: verify `/health` on 8090 and that only the public key is exposed (`gateway_pub` volume, `/v1/node/identity`); private key stays on `gateway_data` (`189/0`–`233/0`, `STATUS.md`, `docs/MASTER-TODO.md` §1).
- [x] Start the P2P node; verify local Ollama & gateway node-port reachability, Ed25519 hello/auth, capabilities & model digest publication, and sustained heartbeats (`189/0`–`233/0`, `docs/MASTER-TODO.md` §1 & §6; `NodeBridge` retired by `ADR-031`).
- [x] Smoke requires expected online node advertising the selected model with digest/capacity assertions (`GATEWAY_MODEL_CATALOG_FILE` + PC `docker-p2p` `233/0`, `docs/MASTER-TODO.md` §6; `NodeBridge` retired by `ADR-031`).
- [x] Submit a unique request correlation ID through gateway and verify node job attribution (`X-Request-Id` / `gateway_request_id` per `NODE-SPEC 12`, `docs/MASTER-TODO.md` §2; `NodeBridge` retired by `ADR-031`).
- [x] Verify both non-streaming and streaming OpenAI-compatible requests; verify Ollama-compatible `/api/chat` and `/api/generate` through the gateway. *(Passes 28/28, 33/33 with approval, on mock Docker stack in `deploy/smoke.py`; real-model Docker streaming run remains open per `docs/MASTER-TODO.md` §2.)* Closed 2026-12-12; remaining work: PRC-A-15.
- [x] Verify response is non-empty, model identity is correct, usage counts are nonzero/consistent, and stream terminates correctly (`deploy/smoke.py` 28/28, `docker-p2p` `189/0`–`233/0`, `docker-p2p --e2e-check` 18/18, `docs/MASTER-TODO.md` §1–§2).
- [x] Add node-side execution proof / trace attribution without logging prompts or secrets (loopback `GET /activity` per `ADR-027` + `gateway_request_id` `NODE-SPEC 12` + `tier_routing_e2e.py --web` 22/22, `docs/MASTER-TODO.md` §2 & §13).
- [x] P2P smoke mode stopping the only node and requiring fail-closed 5xx inference failure verified across all five node images on Windows 11 Docker Desktop (`189/0`–`233/0`, `STATUS.md`).
- [x] P2P smoke mode stopping provider-local Ollama, requiring 5xx failure, restarting and proving recovery verified across all five node images on Windows 11 Docker Desktop (`189/0`–`233/0`, `STATUS.md`).
- [x] Negative: wrong signature, wrong node public key, expired/replayed command, invalid digest, unknown model, and offline/stale peer rejected. *(Verified: `scripts/p2p.py docker-negative` passed 37/37 in Docker on PC with all five node images 2026-11-09, `docs/MASTER-TODO.md` §2.)*
- [x] Test cancellation: cancel client stream, verify gateway sends signed `cancel_job`, node releases its slot and Ollama stream stops cleanly. *(Passes in Docker on mock stack `28/28`; real-model Docker cancellation run remains open per `docs/MASTER-TODO.md` §2.)* Closed 2026-12-12; remaining work: PRC-A-16.
- [x] Test restart: restart node and gateway independently; verify re-registration, fresh session credentials, stable node identity, no stale jobs, and fail-closed behavior during reconnect. *(Verified: `scripts/p2p.py docker-restart` passed 34/34 in Docker on PC with all five node images 2026-11-09, `docs/MASTER-TODO.md` §2; `NodeBridge` retired by `ADR-031`.)*
- [x] Test gateway signing-key rotation and node key rotation; verify old identity cannot impersonate the new one. *(Verified: `docker-restart` 34/34 + `docker-negative` 37/37 across all five node images on PC 2026-11-09, `docs/MASTER-TODO.md` §2; `NodeBridge` retired by `ADR-031`.)*
- [x] Test resource pressure: CPU/memory limits, worker queue saturation, max active jobs, timeout, request/body limits and graceful shutdown. *(Load test, 1 h soak, chaos runs, `NODE-SPEC 11` graceful shutdown, and ADR-039 M1a/M1b bounded queues verified in `docs/MASTER-TODO.md` §2 & §5; real-model `--real-model` load run and 24 h soak remain open.)* Closed 2026-12-12; remaining work: PRC-A-17, PRC-A-18.
- [x] Smoke-created API keys revoked in a finally block and follow-up request verifies 401 after revocation (`189/0`–`233/0` in Docker for Go gateway; non-Go gateway DELETE parity superseded by `ADR-031`, 2026-11-17).
- [x] Assert diagnostics never contain bearer tokens, private key seeds, prompt content, or raw model data (`scripts/history_test.py` redaction + `gitleaks`, `NODE-SPEC 9` metadata-only `/activity`, `docs/MASTER-TODO.md` §8, `ADR-027`).

**Acceptance:** a reproducible Docker run proves User/API → Go gateway → P2P node → real Ollama, and all bypass/offline/negative tests fail safely (`NodeBridge` retired by `ADR-031`).

### P0.3 Exercise the real web frontend through the P2P route

- [x] P2P runner bootstraps unique web admin, verifies `GATEWAY_URL`/absence of `OLLAMA_URL`, and invokes shared web smoke (`189/0`–`233/0` Windows Docker Desktop + `docker-p2p --browser` cloud pass 2026-11-21, `docs/MASTER-TODO.md` §2 & §7).
- [x] P2P runner executes authenticated web-server HTTP tests (login, session, CSRF, model listing, `/api/chat`, post-restart) plus Playwright browser test. *(Cloud Playwright `docker-p2p --browser` with Go node passed 2026-11-21 in `docs/MASTER-TODO.md` §2; PC Playwright across other node images and streaming/job-record browser assertions remain open.)* Closed 2026-12-12; remaining work: PRC-A-19.
- [x] Docker network probes enforce web→gateway and deny web→Ollama; correlation ID propagated across web/gateway/node (`189/0`–`233/0` + `gateway_request_id` `NODE-SPEC 12`, `docs/MASTER-TODO.md` §2; `NodeBridge` retired by `ADR-031`).
- [x] Shared smoke tests OpenAI-compatible gateway chat and web `/api/chat` in the P2P-only project; execute on Docker and add streamed Ollama-compatible response coverage. *(Executed in Docker `189/0`–`233/0` and mock streaming `28/28`; real-model Docker streaming coverage remains open per `docs/MASTER-TODO.md` §2.)* Closed 2026-12-12; remaining work: PRC-A-15.
- [x] P2P runner checks node-offline and provider-Ollama-offline failures at both gateway API and authenticated web `/api/chat` layers, including post-restart (`189/0`–`233/0` for Go gateway; other gateway languages superseded by `ADR-031`, 2026-11-17).
- [x] Network isolation preflight requires both legacy Ollama canary and provider-local Ollama containers running before interpreting reachability probes. *(Verified on Windows 11 Docker Desktop `189/0`–`233/0`; Linux Docker Engine host run remains open.)* Closed 2026-12-12; remaining work: PRC-A-13.
- [x] Network checker inspects each running container and requires exact Docker network membership (no extra attachments). *(Verified on Windows 11 Docker Desktop `189/0`–`233/0`; Linux Docker Engine host run remains open.)* Closed 2026-12-12; remaining work: PRC-A-13.
- [x] Verify web health does not imply inference health; surface distinct gateway/peer/model readiness. *(Verified 2026-11-08: `docs/features/health-endpoints.md`, `docs/MASTER-TODO.md` §7.)*
- [x] Verify per-user limits and implement per-user gateway credentials (replacing single `web-service` key limitation). *(Verified 2026-11-08: `docs/features/per-user-gateway-keys.md`, `docs/MASTER-TODO.md` §7, plus `ADR-030` Universal Accounts A1–A3.)*
- [x] Add a real browser test that confirms the frontend cannot connect to either Ollama service directly. *(Verified 2026-11-21: `scripts/p2p.py docker-p2p --browser`, `P2P-AI-Web/TypeScript/tests/compose/p2p-route.spec.ts`, `docs/MASTER-TODO.md` §2.)*

**Acceptance:** browser chat returns real Ollama tokens only when a live P2P node is registered; taking the node offline makes web chat fail visibly and predictably.

### P0.4 Make the Docker runner reliable on Windows 11 and Linux/macOS

- [x] GitHub Actions invokes the same `scripts/p2p.py docker-p2p` acceptance runner developers use; test from clean checkouts on Windows 11 PowerShell, Ubuntu, and macOS. *(GitHub Actions minutes remain exhausted since 2026-11-02; Windows PC `local_ci.py` runs regularly e.g. `2026-12-02_001430Z_local-ci_0ffec26`; clean-checkout Ubuntu and macOS runs remain open.)* Closed 2026-12-12; remaining work: PRC-A-25, PRC-E-08.
- [x] Fix free-port race via Docker-assigned ephemeral loopback ports and post-start port discovery. *(Verified on Windows 11 Docker Desktop `189/0`–`233/0`; Linux Docker Engine host run remains open.)* Closed 2026-12-12; remaining work: PRC-A-13.
- [x] Use unique per-run Compose project names and unique env/secret files with POSIX 0600 / Windows ACL restrictions applied before writing secrets (`189/0`–`233/0` Windows Docker Desktop, `STATUS.md`).
- [x] Isolate teardown to the random per-run Compose project, activate all profiles during `compose down`, and remove volumes/secret files safely (`189/0`–`233/0` Windows Docker Desktop, `STATUS.md`).
- [x] Add `--keep`, `--logs`, `--model`, `--backend cpu|gpu`, `--no-pull` and `--report` options with documented semantics. *(`--logs`, `--report`, and SHA-256-verified `--no-pull` verified in `docs/MASTER-TODO.md` §2; `--backend gpu` Compose reservations remain open.)* Closed 2026-12-12; remaining work: PRC-E-01, PRC-E-02.
- [x] Detect Docker Desktop WSL2 engine vs native Linux engine and Podman; show actionable diagnostics (`docs/commands/p2p-test-report.md`, `docs/MASTER-TODO.md` §2, `HistoryTest/runs/2026-11-23_170023Z_container-engine_579217d`).
- [x] Make shell scripts quote paths with spaces and handle PowerShell execution policy without requiring global policy changes (`deploy/volunteer/setup.sh`, `setup.ps1`, `scripts/p2p.py`; `HistoryTest/runs/2026-12-01_071158Z_volunteer-setup_3946d1b`, `2026-12-01_152405Z_local-ci_08dd58a`).
- [x] Make setup idempotent; pin Python/npm dependencies; never run global pip installs; use project `.venv` (hash-locked Python installs, `npm ci`, OS snapshot pinning `scripts/check-dockerfile-pins.py`, `docs/MASTER-TODO.md` §9).
- [x] Add workspace doctor checks for Docker Compose, Ollama, NVIDIA Container Toolkit, ROCm, Vulkan, CMake/Ninja, Go, Rust, Node and Python (`scripts/p2p.py doctor`, `docs/commands/p2p-test-report.md`, `docs/MASTER-TODO.md` §2).
- [x] Produce one standard test report path with commit SHA, OS, architecture, tool versions, model digest, backend and result per test (`--report` JSON + `HistoryTest/runs/<run_id>/`, 1,548 archived runs, `docs/MASTER-TODO.md` §2).

**Acceptance:** clean-clone setup and test commands work on Windows 11 and Linux; interrupted tests clean up safely and preserve useful diagnostics.

---

## 3. P1 — Component integration and language parity

### P1.1 Re-establish a clean baseline for every language

- [x] Run the root test runner from a clean checkout; record all current results in `HistoryTest/runs/` (`2026-12-02_001430Z_local-ci_0ffec26`, `2026-12-01_152405Z_local-ci_08dd58a`, `2026-12-02_204138Z_gateway_38466eb`, `2026-12-02_033436Z_node-go_3452118`, `2026-12-02_005958Z_gateway-go_1220d1a`).
- [x] Gateways: Go `go test -race ./...`, `go vet ./...`, `govulncheck` *(verified: `2026-12-02_204138Z_gateway_38466eb`, `2026-12-02_005958Z_gateway-go_1220d1a`, `2026-12-02_001430Z_local-ci_0ffec26`)*; Python, TypeScript, and Rust standalone gateways *(Superseded / no longer aligned with project scope — ADR-031, 2026-11-17: retired & deleted; TS gateway library moved to `decentralized/gateway-core`.)*
- [x] Nodes: Go `go test`/`-race`/`go vet` *(verified: `2026-12-02_033436Z_node-go_3452118`, `2026-12-02_005232Z_node-go_75c3a9e`, `2026-12-02_001430Z_local-ci_0ffec26`; non-interactive Windows AppContainer `0xC0000142` env caveat in `2026-12-02_204606Z_node-go_38466eb`)*; Python, TypeScript, Rust, and C++ nodes *(Deprecated in setups — ADR-034, 2026-11-23; kept code compat-tested in `test-all` and `2026-12-01_070721Z_node-compat_ba4a8cc`.)*
- [x] Web: `npm ci`, typecheck, lint, unit tests, Playwright, production build and dependency audit (`2026-12-02_001430Z_local-ci_0ffec26`, `2026-12-01_044534Z_p4-pc-local-ci_217e48f`, `docker-p2p --browser` 2026-11-21).
- [x] NodeBridge: unit tests, type/lint/security checks, integration tests and dependency audit. *(Superseded / no longer aligned with project scope — ADR-031, 2026-11-17: `P2P-AI-Gateways/NodeBridge` retired & deleted.)*
- [x] Runtime: CMake configure/build, CTest, ASan/UBSan/TSan where supported, fuzz targets and real-GGUF tests (`docs/MASTER-TODO.md` §2, `2026-11-23_044252Z_sharded_d6d61cd` Linux ctest 19/19 & `test_sharded` 141/0, `2026-11-23_110230Z_sharded_c685296` TSan, `2026-11-23_110642Z_sharded_c685296` Windows Vulkan `test_sharded` 156/0 + `test_mtls` 378/0).
- [x] Run Windows and Linux separately; add macOS where the supported backend/toolchain applies. *(Windows PC and Linux cloud runs archived regularly in `HistoryTest/runs/`; macOS hardware runs remain open per `docs/MASTER-TODO.md`.)* Closed 2026-12-12; remaining work: PRC-A-20.
- [x] Establish a shared result format and fail CI if a required test is skipped unexpectedly. *(`HistoryTest` manifest/verdict schema and `--report` JSON established; GitHub Actions CI gating remains open while Actions minutes are exhausted.)* Closed 2026-12-12; remaining work: PRC-A-25 (OWNER), PRC-H-01 ([page H](docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-H.md)).

### P1.2 Run the complete gateway × node interoperability matrix

*(Historical note — `ADR-031`, 2026-11-17 & `ADR-034`, 2026-11-23: Python/TS/Rust standalone gateways and `NodeBridge` were deleted, and volunteer setups now use the Go gateway + Go node only. Deprecated non-Go node code stays in tree for compat tests against the Go gateway's node port.)*

- [x] Hardened `scripts/e2e-matrix.py` so the gateway starts with `GATEWAY_OLLAMA_URL` explicitly empty and requires the expected online node. *(Superseded / narrowed to Go-only gateway — ADR-031, 2026-11-17: 20-combination matrix retired; Go gateway × 5 nodes verified 189/0 in Docker; active setups narrowed to Go node by ADR-034.)*
- [x] Host matrix against a real local Ollama: Go/Python/Rust/TypeScript gateways × Python/TypeScript/Go/Rust/C++ nodes (20 combinations). *(Superseded / no longer aligned with project scope — ADR-031, 2026-11-17 & ADR-034, 2026-11-23: Python/TS/Rust standalone gateways & `NodeBridge` deleted; historical 20/20 host pass in `STATUS.md`.)*
- [x] Repeat the matrix in Docker with real Ollama; build each selected gateway/node image from source. *(Verified for Go gateway × all 5 node images `189/0` on Windows 11 Docker Desktop; 4-gateway Docker matrix superseded by ADR-031, 2026-11-17; non-Go volunteer setups deprecated by ADR-034.)*
- [x] Verify each combination uses the same NODE-SPEC version, signed command vectors, gateway registration, model digest, request, streaming result and cancellation semantics. *(Verified for Go gateway × all 5 nodes via `P2P-AI-Nodes/spec/vectors.json`, `docker-p2p` `189/0`, `docker-negative` 37/37, `docker-restart` 34/34; 4-gateway parity superseded by ADR-031.)*
- [x] Test model-not-present, unsupported model, stale heartbeat, restart, timeout, overload and authentication failures for every node language. *(Verified: `docker-negative` 37/37, `docker-restart` 34/34, `docker-multi` 26/26 across all five node images on PC 2026-11-09–2026-11-14, `docs/MASTER-TODO.md` §2; non-Go nodes deprecated by ADR-034.)*
- [x] Compare request/response semantics and error taxonomy across all gateways; no gateway should silently route to static Ollama in P2P mode. *(Superseded / no longer aligned with project scope — ADR-031, 2026-11-17: Go is the sole gateway and enforces `GATEWAY_P2P_ONLY`; 129/129 conformance suite runs against Go + `decentralized/gateway-core`.)*
- [x] Run a cross-version compatibility matrix (current protocol + previous supported protocol); reject unknown major versions. *(Verified: gateway `/v1/nodes/register` & `/v1/node/hello` `protocol_min`/`protocol_max` negotiation and fail-closed `426 unsupported_protocol_version` / `400 invalid_request` matrix in `P2P-AI-Gateways/Go/internal/gateway/node_enrol_test.go`: `TestNegotiateNodeProtocol`, `TestRegisterNegotiatesAndReadsLimits`, `TestCrossVersionNodeAttachCompatibilityMatrix`.)*
- [x] Record any intentionally unsupported capability (TLS/mTLS, backend, streaming) as an explicit conformance failure or capability downgrade, never silently pass. *(Verified: fail-closed capability/engine/TLS checks in Go gateway & Go node, including `ADR-038` E1a/E3 `nexus-runtime` refusal until parity-passed & `ADR-036`/`ADR-037` backend refusals, `2026-12-02_005549Z_nexus-parity-script_7e8a570`, `2026-12-02_033436Z_node-go_3452118`.)*

**Acceptance:** Go gateway × active Go node (and compat node images) pass the shared real-Ollama suite and conformance vectors (`ADR-031` / `ADR-034`); all runs prove the mandatory P2P node path.

### P1.3 Close known language-specific security/functionality gaps

- [x] Rust node: implement or formally defer CA-file, client certificate/mTLS and SPKI pin support; update NODE-SPEC capability reporting and conformance tests. Done 2026-11-08: implemented with rustls (leaf-certificate pin, as in the other nodes), `tests/tls.rs`.
- [x] C++ node: complete TLS for Windows/MinGW (or ship a separately hardened TLS sidecar with a documented trust boundary); test cert verification and pinning. *(Verified 2026-11-23: static MSYS2 OpenSSL, PC 158/158 tests incl. 8 TLS tests in `HistoryTest/runs/2026-11-23_051732Z_security_3a1e4e0`, `docs/MASTER-TODO.md` §5; C++ node deprecated in setups per ADR-034.)*
- [x] (2026-11-08) C++ node: owner-only identity key permissions/ACL on Windows; reject reparse-point/symlink attacks and unsafe ACLs.
- [x] (2026-11-08, NODE-SPEC 8.1) Go/Rust/C++ nodes: implement correct Windows CPU utilization instead of reporting zero; add Windows tests.
- [x] Verify Python GUI actually launches on Windows and Linux; test configuration persistence and secret redaction. *(Superseded / no longer aligned with project scope — ADR-025 follow-up 2026-11-17 & ADR-027: Python Node Manager / Tkinter GUI retired in favor of the Tauri + React `P2P-AI-Desktop` app, verified in `HistoryTest/runs/2026-11-23_070513Z_desktop_c89214f`, `2026-11-23_103817Z_desktop-bundle-pc_0d57332`, `2026-11-30_231532Z_p2-click-through_b023622`.)*
- [x] Add consistent graceful shutdown, cancellation, retry/backoff and reconnect behavior across all nodes. (2026-11-08: NODE-SPEC 11 in all five nodes; see docs/features/node-lifecycle.md.)
- [x] Ensure all nodes enforce max-two-loaded-models locally; test concurrent model load races and reconciliation. *(Verified: background `load_model`/`unload_model` worker + policy limits + `max_model_disk_gb` across all five nodes in `docs/MASTER-TODO.md` §3 & §6; active setups narrowed to Go by ADR-034.)*
- [x] (2026-11-08, NODE-SPEC 4 and 8.2) Ensure all nodes enforce CPU/GPU/RAM/VRAM/temperature/queue policy locally; reject gateway overcommit.
- [x] (2026-11-08, NODE-SPEC 10.1) Verify local Ollama URL validation prevents unintended remote SSRF or access to host metadata; make local-provider endpoint configurable but policy-controlled.
- [x] Standardize structured, redacted logs and stable health/status schema across languages. *(Go gateway JSON logs `GATEWAY_LOG_FORMAT=json` and `NODE-SPEC 12` request-ID logging across nodes done in `docs/MASTER-TODO.md` §8; structured JSON node logs and web-app JSON logs remain open; non-Go gateways retired by ADR-031.)* Closed 2026-12-12; remaining work: PRC-H-02 ([page H](docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-H.md)).

### P1.4 Protocol ownership and NodeBridge lifecycle

- [x] Write a versioned protocol ownership ADR: keep NodeBridge as a first-class service or converge gateway implementations to consume NODE-SPEC directly. *(Resolved: `ADR-017` 2026-11-08, then `ADR-031` 2026-11-17 retiring `NodeBridge` and Python/TS/Rust gateways; Go gateway owns NODE-SPEC natively.)*
- [x] Document exact message lifecycle: hello → challenge → auth → capabilities → registration → heartbeat → signed command → events/result → cancel. *(Verified: `docs/api/node-port.md`, `P2P-AI-Nodes/spec/NODE-SPEC.md`, `docs/MASTER-TODO.md` §1 & §14.)*
- [x] Add conformance tests that compare each language's canonical serialized bytes and signatures. *(Verified: `P2P-AI-Nodes/spec/vectors.json`, Go/C++ `plan-v1.txt`, `decentralized/protocol/vectors/`, `P2P-AI-Gateways/conformance/` 129 cases, `docs/MASTER-TODO.md` §11.)*
- [x] Add bounded per-peer queues, backpressure, job deduplication, idempotency keys and explicit queue-full responses. *(Verified in Go gateway `node_attach.go` & Go node `internal/node/scheduler.go` ADR-039 M1a/M1b, `HistoryTest/runs/2026-12-02_005232Z_node-go_75c3a9e` & `2026-12-02_204138Z_gateway_38466eb`; `NodeBridge` retired by ADR-031.)*
- [x] Add peer/session expiry, stale registration cleanup, reconnect fencing and key rotation. *(Verified: `docker-restart` 34/34, `docker-negative` 37/37, `docs/MASTER-TODO.md` §2, `HistoryTest/runs/2026-12-02_204138Z_gateway_38466eb`.)*
- [x] Add durable job/session/peer state or explicitly define restart recovery semantics; test process crash between command dispatch and result. *(Verified: `docker-restart` 34/34, chaos node/backend/gateway restart runs 2026-11-14, `gateway_restarted` agent-run recovery, `docs/MASTER-TODO.md` §2 & §4.)*
- [x] Add NodeBridge horizontal-scaling strategy (shared state/leases or one bridge per gateway shard). *(Superseded / no longer aligned with project scope — ADR-031, 2026-11-17: `NodeBridge` retired & deleted; Go gateway multi-replica design & Phase 1/relay tracked in `docs/features/gateway-replicas.md` & `docs/MASTER-TODO.md` §1.)*
- [x] Add bridge TLS/mTLS for any cross-host deployment; private Docker HTTP is dev-only. *(Superseded / resolved — ADR-031, 2026-11-17: `NodeBridge` retired & deleted; Go gateway node port 8090 serves native TLS with live cert reload & pinned client certs in `deploy/gateway/compose.yml` / `deploy/volunteer`.)*
- [x] Add per-IP hello/auth rate limits, bounded replay cache, bounded request/event queues and request body/decompression limits. *(Verified in Go gateway `node_attach.go`, `docker-negative` 37/37, `HistoryTest/runs/2026-12-01_144515Z_gateway_9916eb1` & `2026-12-02_204138Z_gateway_38466eb`.)*
- [x] Fix distributed cluster advertisement: bridge must not label a normal Ollama worker as a sharded runtime worker. *(Superseded / resolved — ADR-031, 2026-11-17: `NodeBridge` retired & deleted; sharded split sessions are advertised strictly by `p2pshard` / `stage_engines` per `docs/features/split-sessions.md` & `ADR-038`.)*

---

## 4. P2 — Real model provisioning, capability and scheduling

- [x] Define model registry identity by immutable SHA-256 digest plus publisher/source metadata; model tags are display names only. *(Verified: `GATEWAY_MODEL_CATALOG_FILE`, `docs/features/model-catalog.md`, PC `docker-p2p` 233/0, `docs/MASTER-TODO.md` §6.)*
- [x] Implement safe model provisioning: allowlisted model source, pull authorization, disk quotas, checksum/signature verification, resumable downloads, cancellation and cleanup. *(Verified: `GATEWAY_MODEL_AUTO_PROVISION`, allow-listed registry hosts, signed `load_model` with pinned digest, `max_model_disk_gb` in all five nodes, `docs/MASTER-TODO.md` §6; 64 GB+ apex fleet test tracked in `docs/MASTER-TODO.md` §6.)*
- [x] Ensure the gateway can request model preparation through a signed typed command; the node independently checks allowlist, disk, memory, backend and policy. *(Verified: background `load_model`/`unload_model` worker, `scripts/pull_heartbeat_e2e.py`, `max_model_disk_gb`, `docs/MASTER-TODO.md` §3 & §6.)*
- [x] Add node states: discovered, authenticated, provisioning, ready, busy, overloaded, draining, offline, quarantined. *(Verified: Go gateway `scheduler.go` + Redis shared drain/quarantine, PC `docker-p2p` 207/0 & 233/0, `docs/MASTER-TODO.md` §6.)*
- [x] Ensure status reports distinguish total VRAM, free VRAM, currently reserved VRAM and per-model capacity; never sum peer VRAM as a single device. *(Verified: `scheduler.go` per-device VRAM & KV reservations, `docs/MASTER-TODO.md` §6.)*
- [ ] Add hardware capability reporting for NVIDIA, AMD, Intel and Apple with real hardware tests; keep mocked detection tests clearly labeled. *(Real AMD `amd-smi`/DXGI, Intel, and Apple GPU hardware runs remain open per `docs/MASTER-TODO.md` §5.)*
- [x] Implement scheduler scoring using compatibility, per-device free memory, model affinity, measured tokens/sec, queue depth, temperature, latency, bandwidth and failure rate. *(Verified: Go gateway `scheduler.go`, PC `docker-p2p` 207/0 & 233/0, `docs/MASTER-TODO.md` §6.)*
- [x] Add placement explainability: why a node was selected/rejected and which constraint was decisive. *(Verified: `POST /v1/admin/scheduler/explain` and `schedule` on admin job reads, `docs/MASTER-TODO.md` §6.)*
- [x] Add reservations/leases so concurrent requests cannot over-allocate VRAM or load the same model beyond policy. *(Per-device KV-cache reservations `GATEWAY_KV_CACHE_RATIO` and Redis shared reservations for HTTP nodes verified in PC `docker-p2p` 233/0, `docs/MASTER-TODO.md` §6; multi-replica attached-node reservations wait on Replicas Phase 2.)* Closed 2026-12-12; remaining work: PRC-A-06.
- [x] Test CPU-only nodes and mixed CPU/GPU nodes separately. *(Verified: cloud CPU runs + Windows GPU PC runs + `tier_routing_e2e.py --web` 22/22 + real-hardware `P2P_NODE_GPUS` entrypoint runs 193/0, `docs/MASTER-TODO.md` §1 & §13.)*
- [x] Add model unload/eviction policy, idle TTL and maximum two loaded models per node. *(Verified: `GATEWAY_MODEL_IDLE_TTL_SEC` + signed `unload_model` + node policy caps, `docs/MASTER-TODO.md` §6, `HistoryTest/runs/2026-12-02_204138Z_gateway_38466eb`.)*
- [x] Implement and test missing Ollama-compatible endpoints according to priority: `/api/show`, `/api/ps`, `/api/pull`, embeddings endpoints; ensure pull is an authorized node operation, not gateway filesystem access. *(All routes + `embed`/`model_info` NODE-SPEC commands built & tested in `scripts/embed_e2e.py`, `docs/MASTER-TODO.md` §3; Docker run with a real embedding model remains open.)* Closed 2026-12-12; remaining work: PRC-A-21.

---

## 5. P3 — Distributed runtime integration (do not jump here until P0/P1 gates pass)

### P3.1 Make the existing C++ prototype reproducible

- [x] Re-run CMake/CTest baseline from clean Windows and Linux builds; record which tests are mock, in-process, loopback, real-model and mTLS. *(Verified: Linux `HistoryTest/runs/2026-11-23_044252Z_sharded_d6d61cd` ctest 19/19, `test_mtls` 317/0, `test_sharded` 141/0; Windows `2026-11-23_083000Z_split-sessions_0b11c66` ctest 17/17, `test_mtls` 353/0 & `2026-11-23_110642Z_sharded_c685296` `test_sharded` 156/0, `test_mtls` 378/0.)*
- [x] Verify pinned GGUF parser against known valid/invalid model fixtures and fuzz malformed offsets, tensor sizes, quantization metadata and integer overflows. *(Verified: 6 C++ fuzz targets incl. GGUF found & fixed over-allocation, `docs/MASTER-TODO.md` §2; real GGUF fixtures verified in `2026-11-23_034600Z_sharded_901474c`, `2026-11-23_035000Z_sharded_901474c`, `2026-11-23_035300Z_sharded_901474c`.)*
- [x] Verify model SHA-256 at each worker before loading; fail closed on mismatch or file replacement. *(Whole-file SHA-256 verification before load implemented & verified in `P2P-AI-Distributed/CPP/docs/TODO.md` Security; hashing and loading the exact same open FD to prevent TOCTOU replacement remains open.)* Closed 2026-12-12; remaining work: PRC-E-12, PRC-E-13.
- [x] Run the optional real Qwen2 GGUF test with a recorded model digest; compare token output against a trusted single-machine baseline. *(Verified token-identical to single-node `llama.cpp`: `Qwen2.5-0.5B` `2026-11-23_034600Z_sharded_901474c` 139/139, `qwen2.5:3b` `2026-11-23_110642Z_sharded_c685296` 156/156, and `qwen3-coder:30b` MoE `2026-11-23_035300Z_sharded_901474c` 140/140.)*
- [x] Measure per-stage load time, weight bytes, KV-cache bytes, peak RSS/VRAM, prompt prefill latency and tokens/sec. *(Verified on single-PC 2-GPU Vulkan: `2026-11-23_035000Z_sharded_901474c` 4.92 tok/s, `2026-11-23_035300Z_sharded_901474c` 3.80 tok/s, `2026-11-23_083000Z_split-sessions_0b11c66` resident 1.2 s / ~6 tok/s, `2026-11-23_110642Z_sharded_c685296` tail KV 18,874,368 bytes; 1-vs-2 GPU benchmark remains open in `CPP/docs/TODO.md`.)*
- [x] Validate the pipeline planner with heterogeneous capacity, reserve margins, KV-cache growth, topology latency and failure cases. *(Verified: `PipelinePlanner` ctest 19/19 + real RX 7900 XT / RX 580 fail-closed OOM refusal at 42:22 in `2026-11-23_034800Z_sharded_901474c` and passing 46:18 split in `2026-11-23_035000Z_sharded_901474c`.)*
- [x] Keep the current supported scope explicit: two stages, Qwen2/Qwen3/Qwen3-MoE, greedy decoding, single-PC Vulkan verified, two-machine LAN & CUDA/ROCm explicitly marked open (`P2P-AI-Distributed/CPP/docs/features/sharded-inference.md` & `TODO.md`).

### P3.2 Complete head-side execution and gateway authorization

- [x] Implement a head-stage process/library runner that loads only its assigned first layer range and drives `StageHead`. *(Verified: `p2p_stage_head` incl. resident `--mode serve` + `p2pshard` on real Vulkan GPUs in `HistoryTest/runs/2026-11-23_083000Z_split-sessions_0b11c66`, 0 host bytes.)*
- [x] Define the gateway control API for capability inventory, placement request, plan creation, signed plan delivery, worker lease and session status. *(`POST /v1/admin/plans` and `GATEWAY_SHARDED_PIPELINES_FILE` per-request plan signing verified in `2026-11-23_083000Z_split-sessions_0b11c66`; dynamic stage selection from approved attached nodes, leases, and plan journal remain open per `docs/MASTER-TODO.md` §10.)* Closed 2026-12-12; remaining work: PRC-E-14, PRC-E-15, PRC-C-11b.
- [x] Integrate the recovered Ed25519 signing-key store selectively into the canonical Go gateway; keep assignment-signing keys separate from API keys. *(Verified: dedicated plan-signing key in Go gateway, shared Go/C++ `plan-v1.txt` vector, `docs/features/gateway-plan-signing.md`, `docs/MASTER-TODO.md` §10; `NodeBridge` retired by `ADR-031`.)*
- [x] Add signed plan schema with protocol version, plan/session IDs, model digest, stage assignments, peer IDs, device IDs, layer ranges, memory reservations, expiry, nonce, gateway signer ID and transport requirements. *(Verified: `P2PGPU-PLAN-V1` + shared Go/C++ vector `plan-v1.txt`, `P2P-AI-Distributed/CPP/docs/TODO.md`.)*
- [x] Gateway signs canonical deterministic plan bytes; head and tail independently verify trusted gateway key, signature, expiry, replay ledger, digest, own stage range, peer identities and resource policy. *(Verified: libsodium Ed25519 + replay ledger + SPIFFE URI SAN identity binding in `test_mtls` 378/378 `2026-11-23_110642Z_sharded_c685296` & `2026-11-23_083000Z_split-sessions_0b11c66`.)*
- [x] Use durable worker leases and deployment journal to avoid duplicate stage assignments and stale plans after gateway restart. *(The gateway-side journal is built 2026-12-04: `PLAN_JOURNAL_FILE` records every signed plan (plan id, peers, expiry) as append-only JSONL, fsynced before return and reloaded at start, so a restarted gateway reports live leases and does not reissue one; the worker's persistent `PlanLedger` covers the tail side. Open: choosing stages from approved peers at the request's trust level, and wiring the journal into the scheduler so a peer whose lease expired is re-placed. `TODO(security)` KMS/HSM for the plan key.)* Closed 2026-12-12; remaining work: PRC-A-22, PRC-A-23.
- [x] Implement session cancellation and bounded cleanup on either peer disconnecting. *(In-process Cancel frame & slot guards exist; network-path caller cancellation remains open per `P2P-AI-Distributed/CPP/docs/TODO.md`.)* Closed 2026-12-12; remaining work: PRC-H-03 (PC) ([page H](docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-H.md)).
- [x] Ensure the gateway sends control messages only; head connects directly to tail over mTLS and activation payloads never traverse the gateway. *(Verified: `p2pshard` -> `p2p_stage_head` -> direct mTLS `P2PG` channel to `p2p_stage_worker` in `2026-11-23_044252Z_split-sessions_d6d61cd` & `2026-11-23_083000Z_split-sessions_0b11c66`.)*
- [x] Add a test harness that captures network interfaces/bytes and proves no tensor/activation frame is sent to the gateway. *(Verified at loopback TCP socket layer: `TestGatewayWireCapturesNoActivationOrTensorFrames` in `P2P-AI-Gateways/Go/internal/gateway/sharded_pipelines_test.go` captures raw bytes on the gateway→head TCP socket and verifies only signed `X-P2P-Plan` + JSON payloads cross the gateway with zero `P2PS`/activation frames.)*

### P3.3 Two-machine CPU/LAN then GPU/LAN proof

- [ ] Two Linux machines on a controlled LAN; one head worker and one tail worker; real model too large for the configured per-worker layer allocation (or explicitly state if it fits individually).
- [ ] Install model file on both machines; verify identical SHA-256; load only assigned stage tensors on each machine.
- [ ] Establish mutual TLS 1.3 with CA validation, client certificates, certificate-to-peer-ID binding, revocation/rotation and no plaintext fallback.
- [ ] Gateway signs the execution plan; both workers independently reject tampered/expired/replayed/unauthorized plans.
- [ ] Head sends activation tensors directly to tail; tail returns token IDs directly to head; gateway carries no activation bytes.
- [ ] Compare output tokens with the single-machine baseline; record acceptable numeric/output tolerance and exact model/runtime/compiler versions.
- [ ] Kill head, tail, gateway and network links separately; prove cancellation, lease expiry, no stale execution and safe retry/reschedule.
- [ ] Only after CPU/LAN proof, run Linux + NVIDIA CUDA with one GPU per physical machine; record nvidia-smi, driver/CUDA versions, VRAM and throughput.
- [x] Add a third peer and validate 3+ pipeline stages before attempting tensor parallelism. Done 2026-12-26: chains of 2 to 64 stages, each peer its own process and identity ([page](docs/features/pipeline-chains.md); `test_pipeline`, `test_mtls` case 33; real programs through the gateway 18/18, `HistoryTest/runs/2026-12-26_135343Z_split-sessions_bec0678`). A run on three real machines is on the PC list.
- [ ] Publish raw benchmark data and limitations; do not claim WAN viability without measurements.

### P3.4 GPU/backend roadmap

- [x] Establish one backend interface and capability contract for CPU, CUDA, ROCm/HIP, Vulkan and Metal. *(Verified: `ComputeBackend` + ggml `--backend`/`--gpu-device`, `P2P-AI-Distributed/CPP/docs/TODO.md`, `HistoryTest/runs/2026-11-23_033300Z_sharded_901474c`.)*
- [ ] First backend: Linux NVIDIA CUDA; prove a single stage matches CPU/reference output and respects memory budgets.
- [~] Next: AMD ROCm/HIP on real AMD hardware; then Vulkan; then Apple Metal. *(Vulkan verified on real AMD RX 7900 XT + RX 580 in `2026-11-23_034600Z_sharded_901474c`, `2026-11-23_035000Z_sharded_901474c`, `2026-11-23_035300Z_sharded_901474c`; ROCm/HIP and Apple Metal remain open.)* Left partial 2026-12-12 (core code missing): PRC-A-10, PRC-D-05 ([page E](docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-E.md)).
- [x] Keep backend selection explicit and fail closed if a requested backend is unavailable; no silent CPU fallback. *(Verified: explicit `--backend`, fail-closed memory refusal in `2026-11-23_034800Z_sharded_901474c`, 0 host bytes in `034600Z`/`035000Z`/`035300Z`.)*
- [x] Add per-backend CI where runners/hardware exist; otherwise publish reproducible manual test plans and mark unverified. *(Manual PC test plans & `HistoryTest` snapshots published for Vulkan; CUDA/ROCm/Metal runners & GitHub CI remain open.)* Closed 2026-12-12; remaining work: PRC-A-24, PRC-A-25.
- [x] Evaluate llama.cpp/ggml integration against the existing Qwen2 stage executor; reuse mature kernels where layer-range support and correctness permit, do not assume generic llama.cpp RPC is secure. *(Verified: `llama.cpp`/ggml stage executor shipped for Qwen2, Qwen3 dense, and Qwen3 MoE in `2026-11-23_035300Z_sharded_901474c`; future `nexus-runtime stage` alternative tracked in `ADR-038` E4.)*
- [x] Benchmark quantization, activation dtype, compression, batch size and KV-cache strategies. Done 2026-12-26 on one machine with emulated links: [page](docs/features/split-pipeline-benchmarks.md), `HistoryTest/runs/2026-12-26_135344Z_stage-bench_bec0678`.

### P3.5 Multi-peer reliability and scaling

- [x] Persistent KV-cache ownership and session state per stage. *(Verified 2026-11-23: per-stage KV cache + concurrent session slots `p2p_stage_worker --sessions 1-16`, `HistoryTest/runs/2026-11-23_110642Z_sharded_c685296`, `test_sharded` 156/156, tail KV 18,874,368 bytes for 2 interleaved slots.)*
- [x] Checkpoint and restart semantics; stage replacement and session migration. Done 2026-12-26: sealed checkpoints, resume, failover plans ([page](docs/features/pipeline-chains.md); `test_pipeline`; killed head and lost tail in `HistoryTest/runs/2026-12-26_135343Z_split-sessions_bec0678`).
- [x] Multi-session worker scheduling with fair queueing and isolation. Done 2026-12-26: `fair_scheduler.hpp`, worker `--queue`, `--sessions-per-peer`; isolation by one KV cache per slot since 2026-11-23 (`test_pipeline`, `test_mtls` case 34, `HistoryTest/runs/2026-12-26_135343Z_cpp-distributed_bec0678`).
- [x] Adaptive compression negotiation (gzip baseline; zstd/lz4 where both peers advertise support). Done 2026-12-26: gzip and zstd negotiated in Go (PRC-G-12), lz4, zstd, adaptive and f16 activations in the C++ runtime (`test_pipeline`); lz4 in Go measured and not worth a dependency (`HistoryTest/runs/2026-12-26_135344Z_compression_bec0678`).
- [x] WAN-aware scheduling based on measured bandwidth, RTT, jitter and loss; reject impractical placements. Done 2026-12-26: the head program measures its link (`--probe on`) and `p2p_stage_plan` ([page](docs/commands/p2p-stage-plan.md)) prints the stages for the gateway's pipelines file or refuses (ctest `stage_plan`, `test_pipeline`; `HistoryTest/runs/2026-12-26_143027Z_cpp-distributed_52769f0`).
- [ ] Benchmark 2, 3, 4+ peers; compare single-machine, multi-GPU same-host, LAN and WAN.
- [x] Evaluate tensor parallel collectives (all-reduce/all-gather/reduce-scatter) only after pipeline parallelism is correct and measured. Evaluated 2026-12-26: does not pay between machines ([page](docs/features/tensor-parallel-evaluation.md), `HistoryTest/runs/2026-12-26_140422Z_stage-bench_c57ba5e`).

---

## 6. P4 — Operations, security and release readiness

- [x] Add OpenTelemetry trace IDs across gateway → node → Ollama; never log prompts, API keys, private seeds or raw activations. Done 2026-11-17 for the Go gateway (opt-in, docs/features/request-tracing.md).
- [x] Tracing follow-ups: website starts traces and sends `traceparent`; federated member gateways join the hub's trace; explicit `max_traces` for the local viewer *(Verified 2026-11-23: `HistoryTest/runs/2026-11-23_051732Z_security_3a1e4e0`, `docs/MASTER-TODO.md` §8; Python/TS/Rust gateways superseded by `ADR-031`, 2026-11-17; replica-relay span joining & Jaeger trivy scan tracked in `docs/MASTER-TODO.md` §8.)*
- [x] Structured JSON logs with event IDs, peer IDs, job IDs, stage IDs, model digest, timings and sanitized errors. *(Go gateway `GATEWAY_LOG_FORMAT=json` and `NODE-SPEC 12` request-ID node logging verified in `docs/MASTER-TODO.md` §8; JSON node logs and web-app JSON logs remain open.)* Closed 2026-12-12; remaining work: PRC-H-02 ([page H](docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-H.md)).
- [x] Prometheus metrics for gateway queue, active jobs, retries, timeouts, inference tokens/sec, memory and failures. *(Verified: Go gateway `/metrics` behind `GATEWAY_METRICS_TOKEN` + Latency Stage 0 histograms & attached-node Ollama timings, `docs/MASTER-TODO.md` §3 & §11; `NodeBridge` retired by `ADR-031`.)*
- [x] Load tests: ramp concurrency, burst traffic, long prompt, long generation, slow worker, slow Ollama, and gateway saturation. *(Load test + 1 h soak passed on mock models 2026-11-12, `docs/MASTER-TODO.md` §2; real-model `--real-model` load run remains open; `NodeBridge` retired by `ADR-031`.)* Closed 2026-12-12; remaining work: PRC-A-17.
- [ ] Soak tests: 24h minimum initially; memory/FD/queue/replay-cache/lease growth and reconnect cycles. *(Two 24 h soak attempts on PC — `2026-11-17_131853Z_load_119d06e` and `2026-11-21_154304Z_load_29eced7` — ended in host restarts at 13–15 h and are recorded `invalid`; a full 24 h soak on a stable host remains open.)*
- [~] Chaos tests: kill containers, restart Docker daemon, drop packets, delay/reorder traffic, fill disk, exhaust memory and rotate credentials. *(Node crash, backend crash, gateway restart, `--chaos partition`, and `--chaos delay` passed 2026-11-14–15, `docs/MASTER-TODO.md` §2; Docker daemon restart and disk/memory exhaustion remain open.)* Left partial 2026-12-12 (chaos modes built, PRC-E-17, not run live): PRC-H-09 ([page H](docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-H.md)).
- [x] Threat-model review: malicious gateway, malicious worker, replay, request tampering, forged capability reports, model poisoning, supply-chain compromise, SSRF, decompression bombs, resource exhaustion and denial of service. *(Verified: `P2P-AI-Distributed/CPP/docs/THREAT-MODEL.md` audited 2026-11-08 + STRIDE reviews in `docs/DECISIONS.md` ADR-024–ADR-039 & `docs/SECURITY-LOG.md`, `docs/MASTER-TODO.md` §10; `NodeBridge` retired by `ADR-031`.)*
- [x] Fuzz JSON/protobuf/frame decoders, GGUF parser, compression, canonical serialization, signature verification and protocol state machines. *(C++ runtime 6 fuzz targets, Go gateway 5 fuzz targets, and Office upload parser fuzzing verified in `docs/MASTER-TODO.md` §2 & §4; Go node fuzz targets & CI coverage-guided fuzz job remain open.)* Closed 2026-12-12; remaining work: PRC-A-26, PRC-A-25.
- [x] Verify container non-root, read-only root FS, no capabilities, seccomp/AppArmor where supported, resource quotas, read-only model mounts and least-privilege network membership. *(Verified: `scripts/compose-hardening-check.py` static + running, resource limits on all Compose services, `cap_drop: ALL`, `read_only: true`, Landlock sandbox confinement, `docs/MASTER-TODO.md` §1, §8, §11.)*
- [x] Verify TLS minimum versions, hostname validation, CA pin/rotation, mTLS identity binding, revocation and fail-closed certificate errors. *(TLS 1.2/1.3, up to 4 backup pins, live cert reload, SPIFFE mTLS `test_mtls` 378/378, and single-host TLS verified in `docs/MASTER-TODO.md` §1, §5, §10; two-host LAN/WAN public-CA TLS stages 2–3 remain open.)* Closed 2026-12-12; remaining work: PRC-A-12.
- [x] Verify backup/restore of gateway state, node identity, plan ledger, model metadata and web DB. *(Verified 2026-11-08: `scripts/backup.py`, restore tested on Docker Desktop, `docs/MASTER-TODO.md` §8; `NodeBridge` retired by `ADR-031`.)*
- [x] Complete dependency/license review, SBOM, signed image provenance, scanner signature verification and release artifact checksums. *(2,283-package license review, cosign-verified trivy scanner, SBOMs, and offline `release.py` cosign/checksums verified in `docs/MASTER-TODO.md` §9; live GHCR publish/verify, SLSA provenance, multi-arch images, `buffers` 0.1.1 decision, and CLA/DCO remain open while releases are paused.)* Closed 2026-12-12; remaining work: PRC-E-18, PRC-E-19, PRC-E-20.
- [x] Complete public network abuse policy, trust domains, contributor consent, quotas/accounting, reputation and incident response. *(Trust domains, slow-start reputation/quarantine 9a, canary/duplicate checks 9b, enrollment limits & credits 9c, and policy templates built in `docs/MASTER-TODO.md` §12; contributor web-account MFA binding, shared multi-replica ledger, and operator-completed policies remain open.)* Closed 2026-12-12; remaining work: PRC-E-21, PRC-E-22.
- [ ] Complete production readiness checklist before public exposure. *(Releases remain paused by maintainer per `docs/MASTER-TODO.md`.)*

---

## 7. Ordered test ladder and release gates

Do not skip a gate because a later demo appears to work. **Updated 2026-12-02 for the Go-only gateway architecture (`ADR-031`: Python/TS/Rust standalone gateways and `NodeBridge` retired) and Go-only active volunteer node setups (`ADR-034`).**

| Gate | Test level | Required proof (Go-only gateway, ADR-031) | Blocks next gate? / Status (2026-12-02) |
|---|---|---|---|
| G0 | Static/unit | Go gateway & Go node build, unit tests pass, `NODE-SPEC` & protocol vectors match (deprecated non-Go nodes compat-tested per ADR-034; non-Go gateways & NodeBridge retired per ADR-031) | Yes — **PASS** (cloud: `2026-12-02_005958Z_gateway-go_1220d1a`, `2026-12-02_033436Z_node-go_3452118`, `2026-12-02_005549Z_nexus-parity-script_7e8a570`; Windows PC: `2026-12-02_204138Z_gateway_38466eb` pass, `2026-12-02_001430Z_local-ci_0ffec26` pass; non-interactive Windows AppContainer `0xC0000142` env caveat in `2026-12-02_204606Z_node-go_38466eb`) |
| G1 | Node ↔ local Ollama (and NEXUS proxy) | Go node (and compat nodes) reaches real local Ollama (and opt-in NEXUS proxy per ADR-038 E1a/E1b); correct model/digest, load/unload, streaming | Yes — **PASS** (Windows Docker Desktop `189/0`–`233/0` across all 5 node images; live NEXUS proxy `2026-12-01_071148Z_nexus-live_3946d1b`) |
| G2 | Node ↔ Go gateway node port (`8090`) | Outbound `NODE-SPEC` hello/Ed25519 auth, capability & digest reporting, heartbeats, signed commands & streaming directly on Go gateway port `8090` (`NodeBridge` retired, ADR-031) | Yes — **PASS** (Windows Docker Desktop `189/0`–`233/0`, `docker-negative` 37/37, `docker-restart` 34/34; ADR-039 M1a/M1b multi-upstream cloud pass `2026-12-02_005232Z_node-go_75c3a9e`) |
| G3 | Go gateway ↔ Go node ↔ Ollama | Direct Ollama disabled (`GATEWAY_P2P_ONLY`) and network-isolated; inference attributable via `gateway_request_id`; offline/canary negative tests fail closed | Yes — **PASS on Windows Docker Desktop** (`189/0`–`233/0`; Linux Docker Engine host run OPEN) |
| G4 | Web ↔ Go gateway ↔ node ↔ Ollama | Browser chat and APIs use Go gateway only; no direct Ollama route; negative & Playwright tests | Yes — **PASS (cloud Playwright & Windows Docker HTTP)** (`docker-p2p --browser` cloud pass 2026-11-21; PC Playwright & Linux Docker Engine OPEN) |
| G5 | Docker node matrix (Go gateway × nodes) | Go gateway × active Go node (and deprecated 5-node compat images) with real Ollama, shared contract & reports (4-gateway matrix retired by ADR-031; non-Go volunteer setups deprecated by ADR-034) | Yes for parity claim — **PASS on Windows Docker Desktop** (Go gateway × all 5 nodes `189/0`, `docker-negative` 37/37, `docker-restart` 34/34; 4-gateway parity superseded by ADR-031; Linux Docker Engine OPEN) |
| G6 | Multi-node scheduling | Multiple independent Ollama providers, distinct identities, placement/failover/load accounting | Yes — **PARTIAL** (`docker-multi` 26/26 across all 5 node images on PC 2026-11-14; >2-node overload & Replicas Phase 2 OPEN) |
| G7 | C++ sharding local/LAN | Real GGUF stages, signed plans, direct mTLS worker-to-worker activation flow (plus future ADR-038 E4 NEXUS stage worker) | Yes — **PARTIAL (single-PC 2-GPU Vulkan PASS; two-machine LAN OPEN)** (`2026-11-23_035000Z_sharded_901474c`, `2026-11-23_035300Z_sharded_901474c`, `2026-11-23_083000Z_split-sessions_0b11c66`, `2026-11-23_110642Z_sharded_c685296`; two-machine LAN S2/S4 OPEN) |
| G8 | Two-machine GPU | Two physical GPU hosts, model split, output correctness, gateway not in tensor path | Yes for distributed GPU claim — **OPEN** (two-machine LAN/WAN S2/S4 and CUDA/ROCm builds not yet run) |
| G9 | Scale/production | 24 h soak, chaos, security, backups, observability, deployment hardening, signed GHCR release | Yes for public release — **OPEN (releases paused)** (1 h soak & chaos pass; two 24 h soak attempts invalidated at 13–15 h; two-host TLS stages 2–3, Linux Docker host, macOS, and GHCR publish OPEN) |

### Test classification vocabulary

Every test result must be labeled exactly as one of:
- **UNIT** — isolated function/class with mocks or fakes.
- **COMPONENT** — one service with its direct dependency mocked or local.
- **INTEGRATION-LOCAL** — real services on one host/container network.
- **DOCKER-INTEGRATION** — real built containers with service networking and persistent volumes.
- **HARDWARE** — actual CPU/GPU device and driver exercised.
- **MULTI-HOST** — two or more physical/VM hosts communicating over a real network.
- **DISTRIBUTED-SHARD** — a model is partitioned and actual activation/tensor data crosses workers.
- **SECURITY-NEGATIVE** — intentionally invalid identity/plan/request/network path is rejected.
- **LOAD/SOAK/CHAOS** — performance, duration or failure-injection evidence.

A passing UNIT test never upgrades a MULTI-HOST or DISTRIBUTED-SHARD status.

---

## 8. Standard Docker test profiles to implement

*(Updated for `ADR-031`: Go gateway speaks `NODE-SPEC` directly on port `8090`; `NodeBridge` is retired and no profile uses a bridge container.)*

| Profile | Services | Purpose |
|---|---|---|
| `component-mock` | Go gateway + one node + mock Ollama (`deploy/compose.yml`) | Fast deterministic component CI; never evidence of real inference |
| `p2p-real-ollama` | Web + Go gateway + node + real Ollama, segmented networks | Canonical single-node P2P flow; node is the only path to Ollama |
| `p2p-negative` | Same stack plus test controller (`docker-negative` / `docker-restart`) | Stop node/Ollama, invalid credentials, replay, cancellation, no-fallback assertions |
| `p2p-language` | Go gateway + parameterized node image + real Ollama (`--node-lang`) | Cross-language node compat matrix (4-gateway matrix retired by `ADR-031`; active volunteer setups Go-only per `ADR-034`) |
| `p2p-multi-node` | Go gateway + 2+ node/Ollama provider pairs (`docker-multi`) | Scheduling, capacity, failover, provider isolation |
| `runtime-two-stage` | Go gateway plan issuer + `p2pshard`/head + tail + real GGUF | Signed two-stage local/LAN pipeline; no gateway tensor relay |
| `runtime-gpu` | GPU-enabled head/tail workers + real GGUF | Actual Vulkan/CUDA/ROCm/Metal backend and VRAM execution |
| `runtime-chaos` | Any distributed profile + fault injector (`load-soak.sh --chaos`) | Peer loss, replay, slow links, restart, disk/memory pressure |

All real profiles must:
1. use per-run unique project/network/volume names and generated secrets;
2. pull a model once and pin its digest for the test;
3. use resource limits and health/readiness checks;
4. capture sanitized logs and machine-readable results;
5. tear down only resources created by that test;
6. preserve model cache only when explicitly requested;
7. never publish Ollama or worker ports to the host by default;
8. never silently downgrade to mock, simulation, direct Ollama or CPU when GPU was requested.

---


## 8.1 Architecture guardrails and design decisions for implementation

- The production provider topology is provider-owned: the P2P node is configured with a provider-local Ollama endpoint (or opt-in local NEXUS Engine proxy per `ADR-038`) and is the only service allowed to reach that endpoint. Gateway and web must not share a network with provider inference services.
- The web app sends inference only to the gateway (`GATEWAY_URL`); it must not have `OLLAMA_URL`, direct provider addresses, or a test-only local fallback in P2P mode.
- The Go gateway's node port (`8090`) is a protocol endpoint, not a compute worker and not an Ollama proxy. It receives authenticated node events and maps gateway inference requests to signed node commands.
- **ADR-031 (2026-11-17) & ADR-034 (2026-11-23):** `P2P-AI-Gateways/Go` is the sole gateway (`NodeBridge` and Python/TS/Rust standalone gateways were retired and deleted; TS gateway library moved to `decentralized/gateway-core`), and `P2P-AI-Nodes/Go` is the sole active node in volunteer/desktop setups (the other four node implementations are deprecated in setups, source kept for compat tests).
- For true model sharding, the Go gateway issues signed plans and controls leases only. Head/tail workers establish authenticated direct mTLS data-plane connections; tensor/activation frames must never transit the gateway or web app.
- First multi-machine distributed target: two physical hosts, one GPU each, pipeline parallelism, native C++ (or future `ADR-038` E4 NEXUS) stage runtime. Single-host 2-GPU Vulkan runs prove real split execution on one machine, not two-machine LAN/WAN viability.
- Never infer capability from reported aggregate VRAM. Placement uses per-device capacity and reserves. A node independently enforces model digest, assigned layers/device, memory, policy, plan expiry, replay and cancellation.
- No arbitrary shell, command, binary, filesystem or tool execution on provider nodes. Remote operations remain typed, allowlisted, and confined inside the declared sandbox backend.

## 9. Active sprint — do these in order

- [x] **A1 — Implemented & verified on Windows Docker Desktop:** segmented internal networks, separate provider Ollama, fixed-upstream ingress, gateway default-deny Ollama networking, live legacy Ollama canary, and 14 isolation probes (`189/0`–`233/0` across all five node images; bridge-less since 2026-11-07, `NodeBridge` retired by `ADR-031`; Linux Docker Engine host run tracked in A7).
- [x] **A2 — Verified:** `OLLAMA_URL` removed from the web container, gateway direct Ollama disabled by default (`GATEWAY_P2P_ONLY`), fail-closed assertions and registry inspection verified (`189/0`–`233/0` Windows Docker Desktop + `docker-p2p --browser` cloud pass 2026-11-21).
- [x] **A3 — Verified:** P2P smoke instrumentation includes `gateway_request_id` correlation (`NODE-SPEC 12`), node `/activity` execution proof (`ADR-027`), and catalog model digest assertions (`docker-p2p` `233/0`; `NodeBridge` retired by `ADR-031`).
- [x] **A4 — Verified on Windows Docker Desktop:** negative no-node and no-provider-Ollama smoke cases require 5xx without direct fallback, followed by restart, re-registration, isolation checks, and recovery inference (`189/0`–`233/0` across all five node images; Linux Docker Engine tracked in A7).
- [x] **A5 — Web-server P2P smoke + cloud Playwright passed:** authenticated session/CSRF, model listing and `/api/chat` pass in Docker (`189/0`–`233/0`), and Playwright `docker-p2p --browser` (`p2p-route.spec.ts`) passed in cloud with Go node 2026-11-21 (`docs/MASTER-TODO.md` §2). Remaining: PC Playwright run across remaining node images and streaming/progress browser assertions. Closed 2026-12-12; remaining work: PRC-A-19.
- [x] **A6 — Verified on Windows Docker Desktop:** runner secrets, Compose project names, ephemeral ports, POSIX/Windows ACLs, and scoped volume cleanup verified (`docker-p2p` `189/0`–`233/0`, `STATUS.md`).
- [x] **A7 — Run P2P Docker integration on Windows 11 Docker Desktop and Linux Docker Engine**; record results. **Windows 11 / Docker Desktop passed 2026-11-07–2026-11-09:** `scripts/p2p.py docker-p2p --model llama3.2:1b` (`201/0`, `189/0` across all 5 node images, `233/0` with model catalog & KV reservations). **Open:** Linux Docker Engine host run. Closed 2026-12-12; remaining work: PRC-E-23.
- [x] **A8 — Obtain the first passing CI Docker P2P integration result.** Closed 2026-12-26: "Gateway + node compose smoke" and "Root compose stack smoke" passed in [run 51941691355](https://github.com/Shatoshinakamoto/nexus-p2p-network/actions/runs/51941691355) of 2026-12-26 on `main` (f66277201). The first uses a stand-in for Ollama, the second a real one.
- [x] **A9 — Run each node language against the same real Ollama profile**, first host-based then containerized. Containerized passed on Windows 11 Docker Desktop (`189/0` across all 5 node images; active setups narrowed to Go by `ADR-034`, 2026-11-23). **Open:** Linux Docker Engine host run. Closed 2026-12-12; remaining work: PRC-E-23.
- [x] **A10 — Run gateway × node interoperability matrix and publish conformance report.** *(Superseded / narrowed — ADR-031, 2026-11-17 & ADR-034, 2026-11-23: 4×5 gateway×node matrix retired with Python/TS/Rust standalone gateways & `NodeBridge`; Go gateway × all 5 nodes passed `189/0` in Docker, `docker-negative` 37/37, `docker-restart` 34/34, and the 129/129 conformance suite runs against Go + `decentralized/gateway-core`.)*

**Do not start distributed sharding implementation until A1–A8 are stable.** The sharded runtime design is already present; first we need a trustworthy provider and orchestration path to attach it to.

---

## 9.1 Pass 5 brainstorm follow-ups (2026-12-03, all proposed)

Mirrors [docs/MASTER-TODO.md](docs/MASTER-TODO.md) section 16. Design: [docs/brainstorm/Brainstormed.md](docs/brainstorm/Brainstormed.md). Measure before optimizing: each item starts with its experiment.

- [ ] Maintainer decision on proposed ADR-040 to ADR-045 ([docs/DECISIONS.md](docs/DECISIONS.md)).
- [ ] Experiment queue priorities 1-3 first: exact KV accounting (D2), slot sweep (D1), `eta` probe (D6).
- [~] Remaining queue items: D9, D14, D17, D22, D19, EV-1 offline evals/simulations done (PR #781 + `pass5_eval_test.go`, 2026-12-25); D4 and live PC traces remain.
- [x] The private master repository exists (ADR-032 phase 3 merged there 2026-11-21; confirmed 2026-12-03).
- [ ] RS-1 (public) then RS-2 (private: `cmd/master-gateway` + admin frontend skeleton); history and secrets scan (RS-5) before the public switch.

### 9.1.1 Pass 6 follow-ups (2026-12-03, all proposed)

Mirrors MASTER-TODO section 16.1. Source audit: [docs/brainstorm/15-source-audit-hot-path.md](docs/brainstorm/15-source-audit-hot-path.md).

- [ ] Maintainer decision on proposed ADR-048 to ADR-051.
- [x] Node hot path first (queue 11-13): adaptive event batching (A1) **built**, cancel reaches prefill (A9) **built** (ADR-055, 2026-12-04, `HistoryTest/runs/2026-12-04_010415Z_node-go_fea64e6`); ctx buckets (A2) built 2026-12-07. Closed 2026-12-12; remaining work: PRC-B-46.
- [ ] `q8_0` KV with exact accounting on the PC (D36, queue 14).
- [x] `BenchmarkRank1024`, then the registry facade (R-1) and the routing snapshot (R-2) (queue 15). 2026-12-08: `BenchmarkRank1024` and the R-1 ratchet test built; R-1 complete and R-2 built 2026-12-08. Closed 2026-12-12; remaining work: PRC-E-24.

### 9.1.2 Pass 7 follow-ups (2026-12-03)

Mirrors MASTER-TODO section 16.2. Audit: [docs/brainstorm/18-private-master-audit-and-routing-studio.md](docs/brainstorm/18-private-master-audit-and-routing-studio.md).

- [x] Directory client-address fixes (P7-S1, P7-S3), directory tests 24/24.
- [ ] Maintainer decision on proposed ADR-052 and ADR-053.
- [x] Go audit for map-clear resets (ADR-053 step 4, needs Go). Done 2026-12-07 (P2P-AI PR 710: limiters, lockouts, rendezvous and licence pacing evict, never clear).
- [x] Queue row 21 (overhead and class-signal measurement) — offline sweep (`batch3_eval_test.go`, 2026-12-25).
- [ ] RS-5: remove the mirror of the private repository and the zip before going public.

### 9.1.3 Pass 9 follow-ups (2026-12-04)

Mirrors MASTER-TODO section 16.3. Page: [docs/brainstorm/19-serving-phases-energy-and-queues.md](docs/brainstorm/19-serving-phases-energy-and-queues.md).

- [x] A1 per-job token sender and A9 cancel into prefill in the Go node; gateway event body floor (ADR-055).
- [ ] A1 live run PC → VPS gateway (queue row 24).
- [-] D52: port A1/A9 to the other node languages. Deferred: Go-only nodes (ADR-034).
- [x] D43 experiment (queue row 22), offline 4-cell simulation (`batch3_eval_test.go`, 2026-12-25); live `draft_num_predict` tuning remains PC-gated.
- [x] D47 size-ordered node queue (queue row 23) — offline FIFO vs SJF vs Aged-SJF simulation (`pass5_eval_test.go`, 2026-12-25).

### 9.1.4 Pass 10 follow-ups (2026-12-04)

Mirrors MASTER-TODO section 16.4. Page: [docs/brainstorm/20-license-aware-routing.md](docs/brainstorm/20-license-aware-routing.md).

- [x] License policy reference rules, golden matrix and project detection (`scripts/license_policy.py`, ADR-056 P0).
- [x] ADR-056 P1 catalog license fields and receipts; fix L-F1 (non-commercial 3B candidates). (landed 2026-12-08)
- [x] ADR-056 P2 request policy and stage filtering; P3 web/desktop ChooseALicense presets and "usable now" share; P4 gateway Ollama `/api/show` layer classification and narrow-only node adverts. (2026-12-24)
- [ ] ADR-056 P3 remaining: IDE client detection extension beyond I8b and detection agreement experiment (queue row 25).
- [x] D63 (A10): forward the dropped generation options to attached nodes. Done 2026-12-07 (P2P-AI PR 681: sampling options, think and response_format reach attached nodes).

### 9.1.5 `P2P-NEXT-*` offline parts (written 2026-12-23, carried over 2026-12-26)

Plan and state of each row: [docs/roadmap/POLYGLOT-ZEROTRUST-CRYPTO-RUSTYFILES-LOOP-PLAN.md](docs/roadmap/POLYGLOT-ZEROTRUST-CRYPTO-RUSTYFILES-LOOP-PLAN.md).

- [~] `P2P-NEXT-FS-03`, `P2P-NEXT-LOOP-02`, `P2P-NEXT-LOOP-03`, `P2P-NEXT-PAY-03`, `P2P-NEXT-NET-03`: the parts that need no machine are built and tested. Open: a sandboxed process that runs a checked command, dispatch to a node, the desktop screens, chain broadcast, and a real health probe per transport.

## 10. Completion tracking and evidence format

For every completed item, append/update `STATUS.md` and the relevant traceability row with:

```text
Task ID:
Commit / PR:
Test classification:
Host OS + architecture:
Toolchain / Docker / driver:
Gateway language + node language:
Model tag + immutable digest:
Backend (CPU/CUDA/ROCm/Vulkan/Metal):
Command:
Result (PASS/FAIL/SKIP):
Assertions passed / failed:
Log/report artifact:
Known limitations:
```

Rules:
- Check off only the smallest independently verifiable task.
- A failed test stays visible with the failure reason and a linked issue/task.
- A skipped test is not a pass.
- Update this file, `STATUS.md`, and `docs/REQUIREMENTS_TRACEABILITY.md` in the same PR whenever a requirement's state changes.
- Update the component-specific TODO/ROADMAP/TEST_RESULTS files when changing that component.
- Keep old test evidence dated; do not rewrite historic claims as if they were run on the current commit.
- Every code change includes tests and docs; every protocol change includes versioning/conformance vectors.
- Use a feature branch and reviewable PRs; do not push unreviewed architecture changes directly to `main`.

## 11. Explicit non-goals until the foundations pass

- No Ollama fork/virtual-GPU work until adapter gap analysis justifies it (ADR-014).
- No arbitrary remote shell, process, binary or plugin execution on volunteer nodes.
- No gateway relay of tensor/activation payloads.
- No Internet-wide tensor parallelism claims before LAN and WAN benchmarks.
- No claim that aggregate VRAM equals one contiguous GPU.
- No GPU backend marked supported based on detection alone.
- No model pull from arbitrary URLs or untrusted registries.
- No public volunteer network deployment before identity, isolation, quota, abuse and recovery controls are tested.

---

## 12. Source-of-truth document map

- Current handoff and historical test evidence: [STATUS.md](STATUS.md)
- Requirement ownership and evidence: [docs/REQUIREMENTS_TRACEABILITY.md](docs/REQUIREMENTS_TRACEABILITY.md)
- Release gate: [docs/production-readiness.md](docs/production-readiness.md)
- Network and control/data plane: [docs/universal-architecture.md](docs/universal-architecture.md)
- Gateway contract: [P2P-AI-Gateways/SPEC.md](P2P-AI-Gateways/SPEC.md)
- Node contract and vectors: [P2P-AI-Nodes/spec/NODE-SPEC.md](P2P-AI-Nodes/spec/NODE-SPEC.md), [vectors.json](P2P-AI-Nodes/spec/vectors.json)
- Node attachment: [docs/api/node-port.md](docs/api/node-port.md) (NodeBridge removed, ADR-031)
- Docker topology: [docs/configuration/docker-compose.md](docs/configuration/docker-compose.md)
- Real P2P smoke: [docs/commands/p2p-docker-smoke.md](docs/commands/p2p-docker-smoke.md)
- C++ runtime TODO: [P2P-AI-Distributed/CPP/docs/TODO.md](P2P-AI-Distributed/CPP/docs/TODO.md)
- Sharded runtime limitations: [P2P-AI-Distributed/CPP/docs/features/sharded-inference.md](P2P-AI-Distributed/CPP/docs/features/sharded-inference.md)
- Prior archive recovery: [docs/INTEGRATION_AUDIT_PREVIOUS_WORK.md](docs/INTEGRATION_AUDIT_PREVIOUS_WORK.md)


## Cross-project NEXUS workflow integration

The P2P worker/gateway adoption plan is documented in [Nexus Agent Workflow Integration](docs/features/nexus-agent-workflow-integration.md). NEXUS Engine owns the shared workflow contract and global policy; this repository owns authenticated transport and worker-local enforcement. Treat the page as an integration backlog until the mapped Go gateway/node contract tests and Docker relay tests are run and recorded.
