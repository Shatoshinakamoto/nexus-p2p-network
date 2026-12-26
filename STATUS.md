# P2P-AI — Project Status & Handoff Log

**Handoff order:** AI_INSTRUCTIONS.md → CLAUDE.md → this file → [docs/REQUIREMENTS_TRACEABILITY.md](docs/REQUIREMENTS_TRACEABILITY.md) → [NEXT_TODO.md](NEXT_TODO.md) → per-project `docs/`.

## 2026-11-21 Status refresh before finishing the roadmap

The maintainer asked to finish the P2P-AI roadmap in full before TandemForge and the IDE, with releases paused. The status
pages were out of date (last reviewed 2026-11-12), so [docs/MASTER-TODO.md](docs/MASTER-TODO.md) ("Where we are", the
work-stream table and a new section 15 for ADR-025 to ADR-032) and [docs/production-readiness.md](docs/production-readiness.md)
now describe `main` at 29eced74. The ranked plan that follows is: node parity across the five node languages, then the
missing end-to-end tests (tier routing live run on the Go node port, a real-browser test through the P2P route, a stack
check against Compose).

| Task | Classification | Host | Command | Result |
|---|---|---|---|---|
| Every served route named in the API pages | STATIC | cloud runner | `python3 scripts/check_api_docs.py` | PASS after the fix: 372 routes, 0 missing (13 missing before); checker tests 26 passed. [Run](HistoryTest/runs/2026-11-21_161833Z_docs_390e707/RUN.md) |

## 2026-11-17 Go is the only gateway (ADR-031)

The maintainer chose to ship the Go gateway only. The Python, TypeScript and Rust gateways and NodeBridge were removed (last commit with them: 56e497b); the TypeScript gateway's code moved to `decentralized/gateway-core`, the base library of the decentralized gateway. Nodes stay in five languages and attach to the Go node port, which `scripts/e2e-matrix.py` now uses directly. Rows below that name those gateways or NodeBridge are history. Details: [docs/DECISIONS.md](docs/DECISIONS.md) ADR-031 and [docs/CHANGELOG.md](docs/CHANGELOG.md).

## 2026-11-09 All open thread pull requests merged; main audited

Fourteen pull requests from the parallel threads were merged one at a time, each after its required test run (the Docker run on the maintainer's PC, or the shorter run agreed for it), between 2026-11-08 18:55 and 2026-11-09 04:20 UTC. In merge order they are: #71 (`17d1171`), #79 (`f9a007c`), #80 (`74cbdf8`), #52 (`2feddea`), #44 (`75aa79b`), #66 (`3edd974`), #65 (`625e45a`), #84 (`a92fcee`), #75 (`0f22627`), #76 (`dbcbeb7`), #81 (`02c3921`), #77 (`d8e2be9`), #82 (`52019f6`) and #83 (`8f528fd`). What each one changed is in [docs/CHANGELOG.md](docs/CHANGELOG.md).

| Task | Classification | Host | Command | Result |
|---|---|---|---|---|
| Redo every merge since `d7350fc` with `git merge-tree` and compare it with the recorded tree; check that every line ever added to the changelog, the security log and the Master-TODO is still there | AUDIT | cloud runner | scripts kept with the audit (method in [docs/CHANGELOG.md](docs/CHANGELOG.md), 2026-11-09 docs entry) | No code or log entry lost; every hand-resolved hunk checked |
| Cross-PR gaps that a textual merge cannot show | AUDIT | cloud runner | review plus the tests below | Three found and fixed: node states for the model lists and peer capabilities (#75), compose mock Ollama attributes (#84), trust filter for provisioning, agent runs and sandbox runs (#76, #81, #77) |
| All component suites on `52019f6` (code identical to `8f528fd`, which changed only images and docs) | UNIT/COMPONENT | cloud runner | Go gateway and node `go test -race`, Rust, Python, TypeScript, web, NodeBridge, `scripts/` tests, gateway conformance | PASS (conformance 118/118 on all four gateways). C++ not run here: CMake cannot fetch its dependencies from github.com in the cloud runner; the PC image runs cover it |
| Static checks on `8f528fd` | STATIC | cloud runner | `scripts/check-dockerfile-pins.py`, `scripts/compose-hardening-check.py --placeholders` per profile, relative link check, Compose build and bind paths | PASS: 17 Dockerfiles, 0 violations; hardening 42 to 112 checks per profile set, 0 failed; 0 broken links |

- Open pull requests that threads started after this round (#85, #86, #89, #90) and the Dependabot updates (#61, #62, #88) are not part of it.

## 2026-11-07 Main repaired, first passing real-Ollama Docker run, gateway accepts nodes directly

Branch `claude/project-thread-b9d20m`, [PR #37](https://github.com/Shatoshinakamoto/nexus-p2p-network/pull/37), merged 2026-11-08 01:58 UTC (`72c1954`); before that, `main` at `584a8e3` did not build.

| Task | Classification | Host | Command | Result |
|---|---|---|---|---|
| Repair conflict markers from `584a8e3` | UNIT | cloud runner (Linux) | `go test -race ./...`, `pytest`, `docker compose config -q` per profile | PASS |
| Real-Ollama P2P Docker run (gateway → NodeBridge → Python node → provider Ollama, `llama3.2:1b`) | DOCKER-INTEGRATION + SECURITY-NEGATIVE | maintainer's Windows 11, Docker Desktop | `python scripts/p2p.py docker-p2p --model llama3.2:1b` | **PASS, 201 / 0 (run 5)**. Runs 1-4 found the model-init DNS, warm-up hang, smoke node-name and missing auto-load bugs, all fixed |
| `auto_load` in Go, Rust, TypeScript, C++ nodes | UNIT/COMPONENT | cloud runner | per-language test suites | PASS |
| Go gateway built-in node attachment (`GATEWAY_NODE_LISTEN`) + node `enroll_token_file` | UNIT/COMPONENT + INTEGRATION-LOCAL | cloud runner | `go test -race ./...`; real gateway binary with the five real node binaries and a mock Ollama on loopback | PASS (every language attached; JSON, streaming and OpenAI chat; node without token refused) |
| Bridge-less real-Ollama P2P Docker run (gateway node port 8090 → node → provider Ollama, `llama3.2:1b`), all five node images | DOCKER-INTEGRATION + SECURITY-NEGATIVE | maintainer's Windows 11, Docker Desktop | `python scripts/p2p.py docker-p2p --model llama3.2:1b --node-lang <lang>` | **PASS, 189 PASS / 0 FAIL for each of the Python, Go, Rust, TypeScript and C++ nodes (python, rust, typescript, cpp on `2d30100`; go on `f8a9305` after the musl regex fix)**. Each run: exact network membership, 14 isolation probes (node reaches only the gateway's node port and its own Ollama), node protocol 404 through ingress, API and web chat through the node, key revocation, gateway restart, node-offline and Ollama-offline 5xx with no fallback, recovery. The first Go run failed closed (entrypoint regex rejected by musl), which led to the fix |
| `deploy/compose.yml` component stack (gateway + node + mock Ollama), all five node images | DOCKER-COMPONENT | maintainer's Windows 11, Docker Desktop | `docker compose -p <unique> -f deploy/compose.yml -f <no-host-port override> up --build --wait`, then `--profile test run --rm smoke` | **PASS, 9/9 per language** |

- Compose no longer starts NodeBridge (2026-11-07): the gateway listens on 8080 and 8090, the node mounts the gateway's public key from the `gateway_pub` volume at `/keys`, and all five node images share one entrypoint (`deploy/node-native-entrypoint.sh`). Compose files pass `docker compose config` for every profile and node language; the entrypoint was run in front of the five real node binaries.
- Not run yet: Linux Docker Engine, any multi-host run, a peer node against a remote gateway over TLS, a real browser test of the web chat.
- All 122 Markdown files were scanned for goals; the grouped list is [docs/MASTER-TODO.md](docs/MASTER-TODO.md) and the phases are in [docs/platform-roadmap.md](docs/platform-roadmap.md).

## 2026-11-04 Go file, agent and Hermes requirements baseline
- Added `docs/GO_FILE_AGENT_HERMES_API.md`: full proposed API and acceptance specification for first-class file uploads/downloads, durable artifacts, ZIP processing, persistent project workspaces, agent runs, Node.js MCP tools and Hermes integration.
- Updated `NEXT_TODO.md` with the Go implementation gates and ordering. The new capabilities are design requirements, not claims of implementation.
- Audited the current language-neutral gateway and node specs. Existing functionality includes OpenAI/Ollama chat routes, `/v1/models`, signed gateway-to-node inference, inline gzip/base64 file input, hash verification, bounded decompression, tool-call forwarding and compressed text result events.
- Major gaps: no first-class resumable upload API/blob store, artifact download registry, project/session workspace persistence, safe ZIP extraction/creation, durable agent lifecycle/approvals, Node.js MCP host, or remote MCP gateway endpoint.
- Hermes compatibility direction is an OpenAI-compatible custom provider using gateway `/v1` and live `/v1/models` discovery. Hermes model-provider configuration and MCP server configuration are separate, so both integrations need separate setup and tests.
- Security requirements recorded: per-object tenant ACLs, scoped expiring node file references, workspace confinement, archive traversal/zip-bomb defenses, resource quotas, no arbitrary shell/host access, explicit approval for side effects, and node-local independent policy enforcement.
- **Validation:** documentation/roadmap only. No file upload, ZIP, MCP, Hermes, workspace or agent workflow implementation/runtime test is claimed.

## 2026-11-04 Go-first reference implementation sprint

- Decision recorded in `NEXT_TODO.md`: the canonical Go gateway and Go node are the first implementations to complete and production-qualify. Other language variants remain parity ports until Go reference acceptance passes.
- Source audit confirmed the Go node already implements NODE-SPEC identity, signed command verification, policy checks, model selection, resource reporting, Ollama execution, and outbound registration. The Go gateway implements the existing API, tier routing, registration, quotas, persistent local state and optional Redis shared state. The current gateway ↔ node integration still uses the transitional NodeBridge because the gateway SPEC and NODE-SPEC wire contracts differ.
- Implemented on branch `go-reference-hardening-2026-11-04`: independent `ollama_tls` configuration for provider-local Ollama (separate from gateway `tls`); config validation rejects TLS settings on HTTP endpoints, malformed SHA-256 pins and a client key without a certificate; relative TLS file paths resolve beside the node config; the node now constructs its Ollama client with the configured trust policy.
- Hardened both Go node and Go gateway HTTP clients to reject redirects. This prevents a gateway/provider/node endpoint from redirecting prompts, signed commands or bearer credentials to another authority. Gateway tests assert a redirect target receives no inference request; node tests cover the same boundary for provider Ollama.
- Added Go tests for custom-CA Ollama HTTPS, rejection of an unknown CA, redirect non-following, malformed TLS combinations, independent provider TLS config, gateway redirect rejection and P2P-only configuration. Added the new field to the shared node example and NODE-SPEC documentation.
- Fixed a Go node executor gap: `max_prompt_bytes` previously did not count chat `messages`, and prompt/file attachments were assigned to `prompt` even when Ollama `/api/chat` ignores that field. The executor now counts messages/tools plus inflated files and attaches additional context to the last user turn without discarding conversation history. Focused regression tests added; CI execution pending.
- Added Go gateway `GATEWAY_P2P_ONLY`: when enabled, startup refuses any non-empty `GATEWAY_OLLAMA_URL`. The root Compose gateway enables it; `docker-compose.direct.yml` explicitly disables it for the legacy compatibility profile. The gateway SPEC documents this guard.
- **Validation status:** source and tests are committed, but no test command has been run locally in this session. [PR #36](https://github.com/Shatoshinakamoto/nexus-p2p-network/pull/36) is open and ready for review; the GitHub workflow-run and commit-status queries currently return no runs/checks. Do not claim CI passes. Real Ollama, Docker, Windows and Linux runtime validation remain outstanding. No production-ready claim is made.
- Immediate next Go gaps: unify the native NODE-SPEC and gateway SPEC contracts or formalize the bridge; add correlation/trace attribution across gateway → bridge → node → Ollama; prove multi-node scheduling, no-fallback behavior, and failure/restart semantics.

## 2026-11-04 follow-up after PR #34 merge

- PR #33 (P2P-only gateway routing and Docker isolation) and PR #34 (authenticated web outage smoke, stricter language-matrix peer assertions, runner/secret cleanup, and network membership checks) are merged into `main`.
- Current follow-up: [PR #35](https://github.com/Shatoshinakamoto/nexus-p2p-network/pull/35) fixes a defect in Docker network-name normalization and adds focused unit tests to CI.
- The network-name fix has source-level coverage only at this point. No Docker Engine run, real Ollama inference, network reachability probe, Windows ACL runtime test, or Linux/Windows acceptance result is claimed. The P2P path remains a release blocker until those runs pass and their logs are recorded.

**Last updated:** 2026-11-07 (see the first section). Previous: 2026-11-04 (PR #34 merged; PR #35 fixes Docker network-name assertions)
**Handoff order:** AI_INSTRUCTIONS.md → CLAUDE.md → this file → [docs/REQUIREMENTS_TRACEABILITY.md](docs/REQUIREMENTS_TRACEABILITY.md) → [NEXT_TODO.md](NEXT_TODO.md) → per-project `docs/`.


## 2026-11-04 P2P node integration work — code added, runtime validation pending
- Created [NEXT_TODO.md](NEXT_TODO.md) as the canonical master engineering TODO, source audit, ordered test ladder, Docker profile plan, release gates and evidence template. It establishes the mandatory path web/API → gateway → NodeBridge → P2P node → provider-local Ollama, with direct gateway Ollama access prohibited in P2P tests. First active sprint is P0 network isolation and no-fallback proof.
- Updated the P2P Docker launcher to use a unique random Compose project, per-run random credentials in a temporary secret file, Docker-assigned ephemeral loopback ports and post-start port discovery; it no longer consumes shared deploy/.env. Default teardown is scoped to that project and removes its volumes. Temporary secret files use POSIX mode 0600 and Windows icacls inheritance removal plus current-user full control; Docker runtime and actual Windows ACL behavior remain unverified.
- Closed a gateway-side Ollama bypass in the default Compose topology: gateway no longer joins direct_ollama or depends on legacy Ollama; GATEWAY_OLLAMA_URL defaults empty. Legacy direct mode is available only through docker-compose.direct.yml. The P2P test now starts a live legacy Ollama canary alongside provider-local Ollama and probes that the gateway cannot reach either. Runtime Docker proof remains pending.
- Hardened P2P smoke credential lifecycle: the temporary API key is revoked in a finally block and the test verifies the revoked key is rejected. The smoke also requires exactly one online docker-live-node peer and checks that it advertises the selected model. Code added; Docker execution pending.
- Added the authenticated web-server smoke to the P2P runner: unique web-admin bootstrap credentials, per-run env-file support in compose-smoke.py, web session/CSRF/model listing and /api/chat through the P2P node, gateway restart/persistence and post-restart network-isolation verification. CI P2P step now runs this web smoke too. It is HTTP/session-level coverage, not Playwright/browser automation. Runtime execution pending.
- Extended the shared web smoke with `--expect-unavailable`: during both provider-node-offline and provider-Ollama-offline injections, it requires gateway API chat and authenticated web `/api/chat` to return 5xx, including after gateway restart. The P2P runner now runs this negative web test in both outages. Code added; Docker execution pending.
- Added explicit fail-closed smoke modes for node-offline and provider-Ollama-offline cases. The P2P runner and CI stop each service, require inference to return 5xx (not direct fallback), restore the service, verify peer/network recovery and require a successful inference again. Code added; Docker execution pending.
- Hardened P2P secret handling further: POSIX/Windows file restrictions are applied before secret bytes are written. If Docker teardown fails, the runner retains the owner-restricted env file and prints the exact recovery command instead of deleting the only credentials needed to remove an orphaned Compose project.
- Corrected profile-aware cleanup: teardown explicitly enables `p2p-node`, `p2p-test` and `direct-ollama` before `compose down`, ensuring profile-scoped canary/node/smoke containers and volumes are included in the isolated cleanup. Runtime verification remains pending.
- Hardened the host language interoperability matrix (`scripts/e2e-matrix.py`): clears `GATEWAY_OLLAMA_URL` for every gateway and now requires exactly one expected online peer advertising the selected model before inference. The 20-combination real-Ollama matrix has not yet been executed on this branch.
- Added provider-local Ollama to the network checker's running-service preflight, so a missing provider container cannot be confused with a successful or failed firewall assertion. Runtime validation pending.
- CI now calls the same `scripts/p2p.py docker-p2p` cross-platform acceptance runner used by developers, rather than duplicating a separate handwritten P2P sequence. The legacy direct-mode compatibility smoke remains a separate gate. Workflow execution and Docker runtime results are pending; no pass is claimed.
- Started active sprint A1/A2: root Compose now defines isolated `p2p-ollama` plus internal `web_control`, `gateway_bridge`, `direct_ollama`, `provider_control`, `provider_backend` networks; only one-shot model-init containers receive outbound `model_egress`. Web cannot reach bridge; gateway can reach bridge but not provider Ollama; bridge cannot reach web or provider backend; node can reach bridge and provider-local Ollama but cannot reach the legacy canary or bypass the bridge to reach gateway/web. Removed `OLLAMA_URL` from the web service. Added a fixed-upstream, non-root Go ingress proxy (with unit tests in its Docker build) because internal-only networks cannot reliably publish host ports on Docker Desktop. It is the only service on `host_access` and joins only `web_control` on the internal side. Added `scripts/p2p-network-check.py` and wired it into local P2P runner and GitHub Actions. It checks forbidden provider-Ollama routes, allowed web→gateway and gateway→bridge routes, registered bridge peer state, and host-published gateway/web ingress. The P2P launcher deliberately starts a legacy Ollama canary on `direct_ollama` while the gateway has no membership in that network; it also starts provider-local Ollama on `provider_backend`. This tests the gateway's network denial while the canary is actually running. **Validation update:** the new Go ingress proxy's four unit tests passed locally with Go 1.23.2, `go test -race` passed, and `go vet` passed. These checks were run against the current branch source copied into an isolated temporary directory. **Docker Compose validation, image build, host-port mapping and network probes remain pending** because this execution environment has no Docker executable/daemon.

- The user reports that the current Go gateway + Ollama + web Docker stack is functioning. That existing gateway/web path was not independently rerun in this session.
- Added a cross-platform workspace launcher: scripts/p2p.py on Windows and scripts/p2p.sh on Linux/macOS. It bootstraps an isolated .venv, checks toolchains, and exposes setup/test/Docker/matrix/stack commands.
- Reworked the live gateway × node matrix entry points to use a shared Python runner. Default: Go gateway × Python/TypeScript/Go/Rust/C++ nodes with a real host Ollama. Optional: all four gateway implementations × all five node implementations.
- Added a separate root Compose p2p-node profile for real Ollama-in-Docker → Python node → NodeBridge → Go gateway. It disables the gateway's direct/static Ollama node so the smoke request must traverse the P2P worker. The mock-based deploy/ stack remains the fast CI test.
- Added per-run random local gateway secrets, separate Compose project/volumes, loopback port allocation, private bridge key volume/public-key-only node mount, and smoke API-key revocation.
- Added Windows/Linux setup and test documentation. PR #30 (merged) adds the first real P2P Docker smoke to CI. Follow-up PR #31 (merged) adds segmented provider networks and mandatory network-isolation probes. PR #33 tracks gateway default-deny Ollama networking, the live canary, isolated per-run credentials/projects/ephemeral ports, smoke-key cleanup and the authenticated web-server P2P smoke. The new current-repository scripts and Compose profile have **not** yet been executed against Docker or a real Ollama service in this session: the available runner has no Docker executable/daemon and no running Ollama service. No workflow result has been observed yet. Do not mark the new P2P Docker path as passing until the PR check or a local run succeeds.
- The user supplied two prior source archives. Their standalone Go packages were extracted and tested here: the 2026-11-02 peer-identity/distributed-deployment Go project passed go test ./... and go vet ./...; the 2026-11-03 Ed25519 gateway signing-key-store package passed go test ./... and go vet ./.... A go test -race ./... attempt was interrupted by the execution time limit and is not counted as a pass. These are tests of the archived projects, not the current canonical repository modules.

## Integration validation (2026-11-01, Windows host) — current truth

Branch `shatoshinakamoto-integration-validation`. Toolchains: Go 1.27, Rust 1.99 (gnu), MinGW g++ 16.2, CMake/Ninja, Node, Python 3.12, Ollama + `granite4:3b`. No Docker, no CI run on GitHub yet. Reproduce with `scripts\test-all.ps1 [-E2e]`.

| Component | Command | Result |
|---|---|---|
| Gateway Go / Rust / Python / TS | `go vet+test` / `cargo test` / `pytest` / `npm test` | PASS (Py 25 pass+1 skip; TS 18) |
| Node Go / Rust / Python / TS | same | PASS (Py 64+1 skip; TS 64+1 skip) |
| Node C++ | cmake+Ninja, ctest | PASS (1 ctest, ~25 cases) |
| Runtime C++ (`P2P-AI-Distributed/CPP`, then `distributed-ai-model-network`) | cmake+Ninja, ctest | PASS 4/4 (incl. two-stage smoke, Python interop) |
| Runtime via `Makefile` | `mingw32-make test smoke` | FAIL on Windows: OpenSSL headers absent for MinGW (mTLS unverified) |
| Web `P2P-AI-Web/TypeScript` | ci, typecheck, lint, vitest, `next build` | PASS (11 tests) |
| `p2p-ai-model-network/worker` and legacy `/gateway` | go vet/test | Folder removed 2026-11-08 (gateway never compiled; worker policy rules live in `P2P-AI-Nodes/Go`); frozen copy in `docs/history/p2p-ai-model-network/` |
| **E2E matrix** gateway{py,go,rust,ts} × node{py,ts,go,rust,cpp} via NodeBridge, real Ollama | `scripts\e2e-matrix.ps1` | **20/20 combos PASS** (20 checks each; Go gateway runs 18, 2 checks N/A) |

**Key integration finding:** gateways and nodes spoke different wire protocols (gateway: `/v1/nodes/register` + inbound `/api/chat` with HMAC; node: outbound-only NODE-SPEC `/v1/node/*` with Ed25519-signed commands). Fixed at the time by a bridge program, `P2P-AI-Gateways/NodeBridge`, which translated between them (it was removed with the Python, TypeScript and Rust gateways, see ADR-031 in [docs/DECISIONS.md](docs/DECISIONS.md); the Go gateway speaks NODE-SPEC itself). E2E checks: auth (401/403), OpenAI + Ollama endpoints (stream and non-stream), client-executed tool call + result round-trip, usage metering, monthly token cap → 429, per-key rate limit → 429, job status with byte counters.

**Not yet verified / gaps:** 4th-cluster *sharded* inference is not bridged (the live 4th-cluster e2e proves gateway routing, final synthesis and compression only; real sharding is the C++ runtime `smoke_two_stage`); GPU backends (NVIDIA CUDA, AMD ROCm/HIP, Vulkan, Metal) are not integrated into the runtime (inference is delegated to Ollama, which itself supports CUDA/ROCm/Vulkan/Metal); AMD/Intel/Apple GPU detection is verified with **mocked** `rocm-smi`/WMI output only (no AMD hardware here; `amd-smi` and DXGI not implemented; WMI AdapterRAM caps at 4 GiB); mTLS unverified (no MinGW OpenSSL); Rust gateway has no native TLS; C++ node is plain HTTP on Windows builds (https/mTLS/pin on Linux/macOS since 2026-11-02); Docker/compose unverified; NodeBridge is single-process/in-memory; web gateway mode uses one `web-service` gateway key and the Python gateway does not stream lower-tier pre-stage progress; nodes need models pre-loaded in Ollama (or `BRIDGE_MODEL_DIGESTS`).

**Follow-up validation (live, real granite4:3b):** `scripts\e2e-tiers.ps1 -Gateways python,go -Web` → 14/14 tier checks per gateway (3-tier climb, 4th distributed cluster, compression between tiers, final synthesis vs original prompt) and 3/3 Playwright tests against the live gateway-wired web (admin cluster/peer views, chat with stage/ETA, OpenAI+Ollama APIs, client-executed tool call, usage caps). NodeBridge: 15 pytest pass. Vendor-neutral GPU: detection (NVIDIA/AMD/WMI/Apple, `driver` + `backend` fields) with mocked-output unit tests in Python, TS, Go, Rust, C++; runtime `BackendKind` test; bridge forwards `accelerator`; NODE-SPEC §8 updated.

## Component status (audit pass 3, 2026-11-01, `main` @ `4afc793`)

| Component | Location | Status |
|---|---|---|
| Nodes (Python, TypeScript, Go, Rust, C++) | `P2P-AI-Nodes/<Lang>/` + `spec/NODE-SPEC.md`, `vectors.json` | Implemented, tests pass, e2e-verified with Ollama; Rust https/mTLS/CA/pin via rustls (2026-11-08); C++ https/mTLS/pin on OpenSSL builds; the never-launched Tkinter prototype was deleted 2026-12-12 (Node Manager replaces it) |
| Gateways (Go, Rust, Python, TypeScript) | `P2P-AI-Gateways/<Lang>/` + `SPEC.md` | Implemented: OpenAI + Ollama APIs, tool calls, metering, limits, tiers, `/admin` GUI; tests + e2e pass; Rust no native TLS |
| NodeBridge | `P2P-AI-Gateways/NodeBridge/` | 15 tests pass; single-process, in-memory |
| C++ distributed runtime | `P2P-AI-Distributed/CPP/` (moved from `distributed-ai-model-network/` on 2026-11-08) | cmake ctest 4/4; sharding only in `smoke_two_stage`; GPU stages via ggml since 2026-11-17; on 2026-11-23 Vulkan on two real AMD GPUs in one PC ran Qwen2.5-32B split 46:18 and qwen3-coder:30b (MoE) equal to llama.cpp; two machines not yet run; mTLS unverified |
| Web frontend | `P2P-AI-Web/TypeScript/` | scrypt + server-side sessions + CSRF, caps, rate limits; vitest 11, build, Playwright 3/3 |
| Worker and legacy Go gateway | `p2p-ai-model-network/` | Folder removed 2026-11-08; frozen copy in `docs/history/p2p-ai-model-network/` |
| Docker Compose, CI | root, `.github/workflows/ci-cd.yml` | Written; compose never run, CI never run on GitHub |
| LICENSE / SBOM / vuln scans | `LICENSE`, `NOTICE`, CI `security-scans` | Apache-2.0 (2026-11-02); SBOM + npm/go/cargo/pip audits run in CI |
## Documentation set (this pass)

[universal-architecture](docs/universal-architecture.md) · [glossary](docs/glossary.md) · [protocol-and-api](docs/protocol-and-api.md) · [security-model](docs/security-model.md) · [build-matrix](docs/build-matrix.md) · [tutorials-quickstart](docs/tutorials-quickstart.md) · [gui-roadmap](docs/gui-roadmap.md) · [language-roadmap](docs/language-roadmap.md) · [latency-roadmap](docs/latency-roadmap.md) · [production-readiness](docs/production-readiness.md) · [traceability](docs/REQUIREMENTS_TRACEABILITY.md). Compression design: [docs/features/compression.md](docs/features/compression.md).

## Known documentation caveats

- Older docs (`architecture.md`, `network-api.md`, `api-reference.md`, `API_SPECIFICATION.md`) may describe planned behaviour as if built; [protocol-and-api.md](docs/protocol-and-api.md) and the traceability matrix are authoritative.
- The reference demo `distributed-p2p-gpu-network` was not readable by the docs session; requirement R-036 needs a manual comparison.

## Handoff log

- 2026-11-01: post-PR #6 refresh (audit pass 3, `main` @ `4afc793`) — traceability matrix, production-readiness, NEXT_TODO and STATUS component table re-derived from code and recorded test runs; stale "nothing compiled / stubs / no OpenAI endpoints" claims removed; gaps preserved. Docs-only: tests were not re-run, results cited from the validation table above.
- 2026-10-30: docs pass — traceability matrix, universal docs, roadmaps, README/STATUS/NEXT_TODO rewritten; naming unified to P2P-AI-Nodes / P2P-AI-Gateways.

## Release gate run — 2026-11-01 (main @ 00f7b08, Windows host)
- `scripts\test-all.ps1`: **exit 0, "All component tests passed."** Gateway Go ok; Gateway Rust 18 pass; Gateway Python 27 pass/1 skip; Gateway TS 20/20; NodeBridge 15; Node Go ok; Node Rust 14+11; Node Python 68 pass/1 skip; Node TS 66 pass (67 tests, 1 skipped); Node C++ CTest 1/1; Runtime C++ CTest 5/5; Web typecheck+lint+vitest 46/46+`next build`; Worker Go ok. Full log kept in the session artifacts (not committed).
- Web Playwright (`npm run test:e2e`): 13/13 passed.
- Native TLS (PR #10, already merged): code reviewed, TLS tests inside the gateway suites above pass. Not done: C++ node TLS, mTLS, WAN.
- **Not rerun in this pass:** opt-in llama.cpp build + real-model smoke; live Ollama e2e matrix/tiers.
- **GitHub CI: every run on main and PR branches so far FAILED with "workflow file issue"** (invalid YAML: python job had no `steps:`). Fixed in this branch; the fixed workflow has not yet run on GitHub, so CI status is **unproven** until checks on the PR are green.
- Dependency scans: see docs/SECURITY-LOG.md.

### GitHub CI status on PR #13 (2026-11-01, run 41321839297 on ac386e3)
- Workflow now parses; first real GitHub runs. Passing at last check: Go (3 modules), Python (3), TypeScript (2), web build, script validation. **C++20 runtime FAILS**: `distributed-ai-model-network/runtime/src/mtls_transport.cpp` never compiled against OpenSSL (missing `X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`, undeclared `ssl_err`, `-Werror` unused parameter) - real R-051 mTLS defect, unfixed here. Rust job, ubuntu/windows test-all and security-scans were still running; no green claim.


## 2026-12-23 NEXUS workflow integration plan

Added [Nexus Agent Workflow Integration](docs/features/nexus-agent-workflow-integration.md) and linked it from the canonical [NEXT_TODO.md](NEXT_TODO.md). This is a contract/adoption plan only. Existing Go gateway/node behavior remains governed by ADRs and recorded test evidence; no new remote-execution capability is claimed. Next work is schema mapping, negative contract tests, then end-to-end Docker relay validation.
