# Production Readiness Checklist

Passing tests is not the same as a deployable public service. Current state: **not production ready**. The gaps that block a public launch are listed under [Known blockers](#known-blockers).

Last reviewed 2026-11-21, against `main` at 29eced74. Releases are paused by the maintainer (2026-11-21) until every feature is finished and tested; the pre-releases `v0.1.0-alpha.N` (since 2026-12-17) are for testing and change nothing in this list. From 2026-11-02 to 2026-12-16 **GitHub Actions was off** (minutes used up): every test listed here ran by hand in a cloud container or on the maintainer's Windows PC, and each run is archived in [HistoryTest](../HistoryTest/README.md). Since 2026-12-17 CI runs on GitHub again.

## Evidence

- **CI on GitHub** (`.github/workflows/ci-cd.yml`): runs for every push to `main` and every pull request again since 2026-12-17; `main` was fully green at f66277201 on 2026-12-26. The jobs are:
  - one per language: `go`, `rust`, `cpp`, `typescript`, `python`, `web`, plus `protocol`;
  - `test-all` on Windows and Ubuntu;
  - scanning: `security-scans`, `secret-scan` and, from 2026-11-12, `sast` (Bandit, gosec, Semgrep with a reviewed baseline, [commands/sast-gate.md](commands/sast-gate.md));
  - `scripts` (script and compose validation);
  - stacks: `component-stack` and `compose-smoke`;
  - `build-images` (publishes to GHCR from `main`).

  [manual-test-procedure.md](manual-test-procedure.md) maps every job to the command that replaces it when GitHub cannot run it.
- **Test history:** 1,219 runs archived up to 2026-11-18 (995 pass, 64 partial, 125 fail, 35 invalid); 373 of them on the maintainer's Windows PC, the rest in cloud Linux containers.
- **Local CI on the PC** (since 2026-11-18, [features/local-ci.md](features/local-ci.md)): `scripts/local_ci.py` runs the old CI checks for all three repositories on the maintainer's PC and posts commit statuses; all three were green on 2026-11-18.
- **Unit and integration tests:** both gateways, all 5 nodes, the C++ runtime, the web app. Reproduce with `scripts/test-all.sh` or `scripts\test-all.ps1`.
- **Load test** (2026-11-12, Windows PC, Docker Desktop, [commands/load-test.md](commands/load-test.md)): the first run found that full nodes were quarantined under load (90 % errors). After the fix the same load passes with 0 errors and clean 503 load shedding. A one-hour soak at 1.5 requests a second answered 5,400 of 5,400 with p95 under 1 s in every 5-minute window and no memory growth.
- **Windows node setup** (2026-11-12, [commands/setup-ps1-pc-check.md](commands/setup-ps1-pc-check.md)): `setup.ps1` in PowerShell 5.1 and 7 against a TLS gateway on the same PC, 65 of 65, single node and three OSes with the host Ollama. It found and fixed two faults (a node advertising the owner's own host models; multi-OS with the host Ollama refused by Compose).
- **Docker runs on the PC:** all five node images against real Ollama (2026-11-07, 189/0 each); the negative and restart suites with all five images (2026-11-09).
- **Per-requirement evidence:** [REQUIREMENTS_TRACEABILITY.md](REQUIREMENTS_TRACEABILITY.md).

## Checklist

| Area | Required before public launch | State |
|---|---|---|
| Build | All components compile in CI on clean machines | ✅ all 22 jobs of `ci-cd.yml` passed on GitHub's machines for f66277201 on 2026-12-26: gateways, nodes, clients, C++ runtime, web app, the desktop app on Linux, `test-all` on Windows and Ubuntu, and the images. Installers of the desktop app are built by hand. |
| Tests | Unit, integration, e2e, load, soak, 2-machine distributed test | 🟡 unit and integration tests for every component; Docker stack suites; a load test and a one-hour soak on one PC (2026-11-12); chaos runs (node crash, backend crash, gateway restart) with Go nodes, each recovered (2026-11-14); backend-crash runs with every node language after the backend breaker, worst request 3.4 to 4.4 s, and 1.4 to 2.4 s with the integration stack's DNS bound; a network partition of a node, given up on in about 6 s, and a slow, lossy link to a node (2026-11-15). Real-model load runs found busy nodes taken for gone (fixed by PR #592; the follow-up for slow model lists is PR #605). The 24 h soak of 2026-11-17 stopped at 14 h 43 min on a Windows Update restart and is recorded `invalid` (PR #602). Missing: a full 24 h soak, any test across two machines or a WAN. |
| AuthN/Z | Strong password hashing, server-side sessions, API keys, real roles, MFA | 🟡 **Web:** Argon2id (PBKDF2 for FIPS, scrypt fallback), opaque HttpOnly sessions, CSRF, roles in the database, TOTP two-factor with recovery codes and `MFA_REQUIRE_ADMIN`, per-user gateway keys (2026-11-08). **Gateways:** hash-only API keys, owner-only atomic key store; Go RBAC + MFA step-up policy library (`AuthorizeAction` requiring recent strong MFA for `apply`/`admin`) in `P2P-AI-Gateways/Go/internal/egressguard` (live route wiring pending). **Universal accounts** (ADR-030): account service with PBKDF2, TOTP, passkeys, PKCE and 5-minute per-gateway tokens; gateways and hubs accept them when opted in (PRs #565, #570, #582, #595). Missing: the apps signing in through it (A3). |
| Limits | Fail-closed rate limits, caps, per-IP flood control, graceful overload | ✅ per-key and per-IP rate limits, lockout, monthly and concurrency caps in every gateway; the Go gateway shares them across replicas through Redis. Since 2026-11-12 a full node is failed over, not quarantined, and an overloaded model answers 503 with `Retry-After`. Since 2026-12-12 the gateway also learns a node's own job limits (register, heartbeat and attach; NODE-SPEC 7.1), and since 2026-12-25 carries them across Redis replicas for HTTP-registered nodes (`PRC-F-30`). |
| Transport | TLS on gateway, mTLS control plane, TLS pin | 🟡 native TLS (1.2 minimum) in all 4 gateways; CA files and pins in the nodes, mTLS and a pin in the Rust node (2026-11-08), and static OpenSSL TLS in the C++ node on Windows (2026-11-23, `PRC-F-33`, 158/158 tests incl. 8 TLS tests). Policy libraries added: `P2P-AI-Gateways/Go/internal/mtlsplan` (TLS 1.3 + SPIFFE SAN/CRL/rotation/no-plaintext + Ed25519 plan/LRU replay) and `P2P-AI-Gateways/Go/internal/egressguard` (TLS 1.3 `X25519MLKEM768` post-quantum gate + SSRF IP/CIDR classifier). Live egress/WAN wiring and a run with real certificates over a WAN are still pending. |
| Enrolment | Signed registration + version negotiation | ✅ enrollment token, Ed25519 identity proof and signed commands; admin approval with approved limits (Go gateway). The Go gateway is the only gateway since 2026-11-17 (ADR-031; NodeBridge removed). Protocol version negotiation (`protocol_min/max`) since 2026-12-12 in the gateway and the Go, Rust, Python and TypeScript nodes, and the C++ node (checked 2026-12-12, PRC-F-32); hardware claims are not attested. Closed 2026-12-12; remaining work: PRC-G-13 (PC: two-host run with different ranges), PRC-H-06 (BUILD: hardware claim attestation). |
| Inference | Real backend, sharded 4th cluster | 🟡 inference is delegated to Ollama (on Windows the AMD GPU through the host Ollama and `ollama-guard`). Sharded inference: signed plans and head/tail binaries exist with one GPU device per stage through ggml (PR #569; Vulkan run only on a software driver, real GPUs, ROCm and CUDA pending) and Qwen3 MoE stages (PR #589); not routed, never run on two machines. |
| API | OpenAI-compatible + tool-call surface; Ollama subset | ✅ the Go gateway (the only gateway since 2026-11-17) serves the OpenAI-compatible and tool-call surface and the Ollama subset, including `/v1/embeddings`, `/api/show`, `/api/ps`, `/api/embed*` and an admin `/api/pull` (2026-11-08); attached nodes of all five languages answer embeddings since 2026-11-12 (`embed`, NODE-SPEC 3.2); and `/api/show` on attached nodes (2026-12-12, `model_info`, NODE-SPEC 3.2). Closed 2026-12-12; remaining work: PRC-B-07 (PC: embeddings run with a real model). |
| Ops | Metrics, tracing, structured logs, health, backups | ✅ health everywhere; Prometheus metrics in all 4 gateways; structured logs with request ids in all 4 gateways (Go 2026-11-08, Python 2026-11-10, TypeScript and Rust 2026-11-11); scripted, checksummed backups. Opt-in OpenTelemetry tracing in the Go gateway with a Jaeger viewer (PR #563), federation member span-linking and website W3C `traceparent` propagation (2026-11-23, `PRC-F-31`; web app has no in-process OTLP exporter). Since 2026-12-12: JSON logs in the five nodes and the web app, AES-256-GCM encrypted backups and a tested backup/restore runbook ([runbooks/backup-restore.md](runbooks/backup-restore.md)). Closed 2026-12-12; remaining work: PRC-H-02. |
| Supply chain | SBOM, pinned deps, vulnerability scans, SAST, LICENSE | ✅ Apache-2.0; lockfiles; CycloneDX SBOM; dependency audits; gitleaks; trivy; Actions pinned by SHA; images pinned by digest; hash-locked Python in images; cosign signing built and used for the v0.1.0 desktop app and IDE drafts (2026-11-18, not published); SAST job with a reviewed baseline (2026-11-12). Beyond the listed requirement: a signed release in a registry, SLSA provenance and cosign verification of scanner downloads (PRC-B-58, OWNER, needs Actions or a release decision). Per-dependency licence review done 2026-11-17 ([files/dependency-licences.md](files/dependency-licences.md)). Closed 2026-12-12; remaining work: PRC-B-58. |
| Containers | Compose stack verified | ✅ Windows 11 / Docker Desktop: every node image, the negative, restart and load suites. Cloud container (Linux Docker Engine inside a sandbox): the stacks and stage 1 of the two-host TLS test. Not yet on a dedicated Linux host. Containers run non-root with no capabilities; the gateway has a read-only root filesystem. Closed 2026-12-12; remaining work: PRC-B-59 (HW: dedicated Linux Docker Engine host, GPU passthrough), PRC-A-12 (PC). |
| Docs | Tutorials, API, build, security | ✅ the docs set, maintained per change, with CHANGELOG, SECURITY-LOG and HistoryTest. A developer API reference for every route ([docs/api/](api/README.md)) is checked against the source by `scripts/check_api_docs.py` (2026-11-12). Weak spot: `NEXT_TODO.md` and `REQUIREMENTS_TRACEABILITY.md` still name the removed gateways in places. |

## Known blockers

- **Secrets in git history:** the dev secrets committed in the root `.env` (commit 3a6d2fd) were rotated on 2026-11-17; the old values stay in git history and must never be used again.
- **No multi-machine evidence:** no two-host run over a LAN or WAN (stages 2 and 3 of [testing/two-host-tls-test-plan.md](testing/two-host-tls-test-plan.md)), no live discovery with public gateways, no two-machine sharded inference.
- **No Linux host run:** the stacks have not run on a dedicated Linux Docker Engine host, nor with GPU passthrough (AMD ROCm or NVIDIA) on Linux.
- **Scale:** a full 24 h soak and gateway replicas with attached nodes (replicas phases 1 and 2) are open.
- Sharded inference is not in the live request path. AMD, Intel and Apple GPU detection in the runtime is tested with mocks only.
- The C++ node uses plain HTTP on Windows.
- A node's hardware is a claim; there is no hardware attestation.
- No signed release has been published to a registry, and the signing keys are files on disk, not in a KMS or HSM.
- Formal compliance: the code follows STIG, FIPS 140-3 and NIST 800-53 practices, but no assessment was done and there are no FIPS builds. Formal compliance needs an outside assessment.

Full prioritized plan: [MASTER-TODO.md](MASTER-TODO.md) and [../NEXT_TODO.md](../NEXT_TODO.md) (release gates G0 to G9).

## History
- **2026-12-26:** Build closed and the blocker "CI on GitHub is off" removed: CI runs on GitHub again since 2026-12-17.
- **2026-12-12 (third pass):** Limits, Enrolment and Ops closed; Build, Tests, AuthN/Z, Transport and Inference stay 🟡 ([PARTIAL-ROW-CLOSURE-2026-12-12-H](roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-H.md)).
- **2026-12-12:** API, Supply chain and Containers closed; Limits, Enrolment and Ops text brought up to date; the other rows stay 🟡 ([PARTIAL-ROW-CLOSURE-2026-12-12-F](roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-F.md)).
- **2026-11-21:** page refreshed for `main` 29eced74: local CI on the PC, secrets rotated, Go-only gateway, universal accounts, tracing, GPU backends, the invalid 24 h soak and the release pause.
- **2026-11-12:** page refreshed: CI marked off since 2026-11-02; blockers fixed since then removed (MFA, Argon2id, per-user web keys, metrics and structured logs in all gateways, Rust node TLS options). Load test, one-hour soak and SAST added; the load test found and fixed node quarantine under load.
- **2026-11-07:** `main` repaired (PR #37, merged 2026-11-08 01:58 UTC). First passing real-Ollama Docker run on Windows (201/0). The Go gateway gained built-in node attachment. All open goals collected in [MASTER-TODO.md](MASTER-TODO.md).
- **2026-11-02:**
  - CI ran fully green on GitHub for the first time.
  - Licence chosen: Apache-2.0.
  - Supply-chain scanning made blocking.
  - Runtime mTLS verified on Linux, and a tail-stage worker added.
  - The Go gateway shares state across replicas.
  - The root compose stack was corrected (unused PostgreSQL removed, gateway keys persisted) and given a CI smoke test.
- **2026-11-01 (audit pass 3, `main` @ `4afc793`):** code built, tested and run end-to-end on one Windows host only. No GitHub CI, Linux, Docker or multi-machine run was recorded.
