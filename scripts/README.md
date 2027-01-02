# Project toolchains and orchestration

The scripts at the repository root discover source projects by build manifests.
They cover the implemented C++ runtime, Go modules, Python sources, and the
Next.js frontend. Planned directories without build manifests are intentionally
not reported as built. Rust support activates when a `Cargo.toml` is added.

## Install toolchains

From PowerShell on Windows:

```powershell
.\scripts\setup-toolchains.ps1
```

The setup uses winget for Go, rustup, CMake, Ninja, MinGW-w64, Node.js LTS,
and Python 3.12 when missing. It
bootstraps official Microsoft vcpkg and installs OpenSSL,
zstd, lz4, and libsodium with vcpkg's `x64-windows` triplet (MSVC libraries).
It selects stable Rust with the GNU target and verifies installed tool
versions; Windows uses `mingw32-make` from WinLibs. The MinGW C++ test build
does not link these MSVC libraries; use MSVC for applications that consume
the vcpkg dependencies, or configure a compatible MinGW triplet separately.
Open a fresh terminal after installation. Check an existing
installation without making changes with
`.\scripts\setup-toolchains.ps1 -VerifyOnly`.

Linux supports apt or dnf; macOS uses Homebrew. These setups install Node.js
and Python 3 along with the native toolchains:

```bash
bash scripts/setup-toolchains.sh
```

These installers require the normal package-manager privileges (sudo on
Linux). Docker Desktop/Engine is optional for language builds and tests.

## Build, test, and lint

```powershell
.\scripts\build-all.ps1
.\scripts\test-all.ps1
.\scripts\lint-all.ps1
```

```bash
bash scripts/build-all.sh
bash scripts/test-all.sh
bash scripts/lint-all.sh
```

Build compiles each discovered Go module, Rust manifest, and the C++ runtime,
syntax-checks the Python node/gateway code, and builds the web frontend. Test
runs Go/Rust/C++ tests, Python tests if present, the gateway conformance suite
(the same requests against the Go gateway and, on Linux, the TypeScript gateway on loopback,
[docs/commands/gateway-conformance.md](../docs/commands/gateway-conformance.md)), and web typechecking. Lint runs
gofmt/go vet, cargo fmt/clippy, the C++ warning-as-error build, Python syntax
checks, and frontend ESLint/typechecking. Python test files require pytest and
fail clearly if it is missing. Project requirements should be installed in
isolated Python virtual environments before running project tests.

The frontend has no lockfile currently; npm commands do not persist a generated
lockfile. Add and commit a reviewed lockfile before expecting repeatable
production dependency resolution.

## Development stack

```powershell
.\scripts\dev-stack.ps1
.\scripts\dev-stack.ps1 down
```

```bash
bash scripts/dev-stack.sh
bash scripts/dev-stack.sh down
```

The `up` action uses the explicit legacy direct-Ollama overlay for compatibility testing; it is not the canonical P2P provider path. It builds services, waits for Compose health checks, and downloads the small default model (`llama3.2:1b`). For the P2P architecture, use `python scripts/p2p.py docker-p2p` (Windows) or `bash scripts/p2p.sh docker-p2p` (Linux/macOS). It
requires Docker Compose v2.17 or newer. When `GATEWAY_ADMIN_KEY`,
`GATEWAY_ENROLL_TOKEN` or `GATEWAY_SIGNING_KEY` is unset, the wrapper generates
a random development value once and reuses it, stored owner-only in the user's
local application/config directory; it is never written to the repository.
Configure managed secrets externally for production. Only the ingress proxy publishes loopback ports for web and gateway; Ollama is not published to the host. The web app keeps its data in SQLite on the `web_data` volume; there is
no database service. The gateway keeps API key digests and usage on the
`gateway_data` volume (`GATEWAY_STATE_FILE`), so keys survive restarts. Every setting is described in
[docs/configuration/docker-compose.md](../docs/configuration/docker-compose.md). Initial stack startup can
take time while Ollama downloads its model. This development Compose setup is
not a production deployment: production requires managed secrets, authenticated
service access, pinned image digests, and a reviewed web dependency lockfile.

The C++ runtime is an executable test/smoke harness, not a network daemon. It
is a one-shot service under the `test` Compose profile:

```bash
docker compose --profile test run --rm p2p-runtime-tests
```

The old root harness `test_integration.py` was removed on 2026-11-12. It tested an
early web API, and `scripts/test-all.sh` never had the `--integration` option it named.
The supported end-to-end checks are `scripts/compose-smoke.py` (below), the deploy
stack smoke (`deploy/smoke.py`) and `python scripts/p2p.py docker-p2p`.

`scripts/compose-smoke.py` is the end-to-end check of the running stack that CI
runs in the `compose-smoke` job: gateway and web authentication, chat through
the gateway and through the web, CSRF, gateway key persistence across a restart,
and key revocation. It recreates the web container and restarts the gateway, so
run it on a development stack only:

```bash
python3 -I scripts/compose-smoke.py   # needs GATEWAY_ADMIN_KEY, WEB_ADMIN_EMAIL, WEB_ADMIN_PASSWORD
```

Every option and check: [docs/commands/compose-smoke.md](../docs/commands/compose-smoke.md). Its Docker-free helpers are tested in `scripts/test_compose_smoke.py`.

`scripts/latency_baseline.py` is the latency stage 0 baseline: fixed chat requests against a test
gateway, then count, mean, p50 and p95 of its latency histograms for exactly those requests. It reads
`GATEWAY_ADMIN_KEY` and `GATEWAY_METRICS_TOKEN` from the environment only. Usually run through
`python scripts/p2p.py docker-p2p --latency-baseline 20`; tests in `scripts/test_latency_baseline.py`.
Every option: [docs/commands/latency-baseline.md](../docs/commands/latency-baseline.md).

`scripts/test_ci_concurrency.py` checks the CI workflow itself: a run on `main` must not be cancelled by the next push,
branches and pull requests still cancel their older run, every job has a time limit, and container images are published
only after the secret scan and the SAST gate. It reads the file as text, takes no options and needs nothing installed.
Background:
[docs/features/ci-security-scanning.md](../docs/features/ci-security-scanning.md).

```bash
python3 -I scripts/test_ci_concurrency.py     # exit 1 names the rule that no longer holds
```

`scripts/test_release_workflow.py` does the same for the release workflow, which only a version tag starts: pinned actions, no
hidden failures, time limits, least rights per job, and the Go line that CI tests with. How a pre-release is made:
[docs/features/release-process.md](../docs/features/release-process.md), section 4.5d.

```bash
python3 -I scripts/test_release_workflow.py   # exit 1 names the rule that no longer holds
```

`scripts/check_api_docs.py` checks that every HTTP route the source serves is named in the developer API
reference ([docs/api/](../docs/api/README.md)). It reads files as text only and needs no services. Its tests are in
`scripts/test_check_api_docs.py`. Every option: [docs/commands/check-api-docs.md](../docs/commands/check-api-docs.md).

```bash
python3 -I scripts/check_api_docs.py          # exit 1 lists each route missing from docs/api/
```

`scripts/go_test_parts.py` runs the tests of one slow Go package in several processes side by side (the gateway
package in about 55 s instead of 190 s) and fails when any listed test has no result. Unit tests:
`scripts/test_go_test_parts.py`. Every option: [docs/commands/go-test-parts.md](../docs/commands/go-test-parts.md).

```bash
python3 scripts/go_test_parts.py              # exit 1 names each failed test
```

`scripts/build_docs_bundle.py` builds [DOCUMENTATION.md](../DOCUMENTATION.md), every documentation page in one file
with a table of contents. The bulk goal lists on its link-only list are linked from the file, not copied in. Tests:
`scripts/test_build_docs_bundle.py`. Every option:
[docs/commands/build-docs-bundle.md](../docs/commands/build-docs-bundle.md).

```bash
python3 scripts/build_docs_bundle.py          # rebuild after a docs change; --check reports a stale file
```

## Current source coverage

| Project | Build and test coverage |
|---|---|
| `P2P-AI-Distributed/CPP` C++20 | Makefile build, runtime tests, smoke test |
| `P2P-AI-Gateways/Go`, `P2P-AI-Nodes/Go` | Each discovered `go.mod`: build, vet, test |
| `protocol/control` | `buf build` and `buf lint` of `control.proto` (lint only) |
| `P2P-AI-Nodes/Python` | Syntax check and pytest when test files exist |
| `P2P-AI-Web/TypeScript` TypeScript/Next.js | ESLint, typecheck, production build |
| Planned Rust/other language directories | Automatically included once manifests are added |

CI is defined by `.github/workflows/ci-cd.yml`. Integration tests require
Docker Compose, healthy database/gateway/web services, and Ollama model
availability. Diagnose failed service healthchecks/endpoints by owning
component; fixed sleeps are not a readiness check.

On pushes to `main`, CI publishes commit-SHA-tagged gateway, web, and C++ runtime-test
images to GHCR only after the language, script, Compose, and integration checks
pass. The previous staging step only printed a deployment message and did not
deploy; this workflow intentionally publishes validated images without
claiming a deployment.


## One-command developer workspace (Windows 11, Linux, macOS)

Use the Python standard-library launcher to select the native PowerShell or Bash scripts automatically.

**Windows 11 (PowerShell):**
```powershell
python scripts/p2p.py setup
python scripts/p2p.py doctor
python scripts/p2p.py test
python scripts/p2p.py docker-node
python scripts/p2p.py docker-p2p --model llama3.2:1b # per-run secrets, project and ephemeral ports
python scripts/p2p.py docker-sharded # two-container sharded inference, real model (docs/commands/p2p-docker-sharded.md)
python scripts/p2p.py docker-p2p --node-lang go --report go.json --logs logs # JSON report + saved logs (docs/commands/p2p-test-report.md)
python scripts/p2p.py matrix
python scripts/p2p.py matrix --gateways all
python scripts/p2p.py stack-up
python scripts/p2p.py stack-down
```

**Linux/macOS (Bash):**
```bash
bash scripts/p2p.sh setup
bash scripts/p2p.sh doctor
bash scripts/p2p.sh test
bash scripts/p2p.sh docker-node
bash scripts/p2p.sh docker-p2p --model llama3.2:1b # per-run secrets, project and ephemeral ports
bash scripts/p2p.sh docker-sharded # two-container sharded inference, real model
bash scripts/p2p.sh matrix
bash scripts/p2p.sh matrix --gateways all
bash scripts/p2p.sh stack-up
bash scripts/p2p.sh stack-down
```

Run from the repository root. On Windows 11 use PowerShell or Windows Terminal; setup uses
setup-toolchains.ps1. On Linux/macOS it uses setup-toolchains.sh and the detected package
manager. Toolchain installation may request administrator privileges. Python project dependencies
are isolated in the repository .venv/; generated environments and local credentials are ignored by Git.

### What each integration test proves

1. **docker-node** runs deploy/compose.yml: the Go gateway with its built-in node port, one node
   (`NODE_LANG`, default Python) and a test-only mock Ollama. It verifies node enrollment/authentication
   and the gateway-to-node inference route in a reproducible, CPU-only container network. It does not
   prove real model quality or GPU execution.
2. **docker-p2p** starts an isolated root Compose project with the real Ollama container, the Go
   gateway, the web front end and one P2P node (`--node-lang python|go|rust|typescript|cpp`, default
   python). The node attaches to the gateway's node port with the enrollment token; there is no bridge
   container. The gateway has no Ollama route, so the request must go through the node. It warms the
   selected model, waits until the node is attached, checks network isolation, then sends real API and
   web chat requests through the node and tests node and Ollama outages. Every run uses fresh volumes,
   so the model downloads again unless `--keep` is used. GPU execution is not covered.
3. **matrix** runs a real Ollama server on the host and tests the selected gateway/node language
   combinations: the Go gateway (the only gateway since ADR-031) with Python, TypeScript, Go, Rust and C++ nodes, each
   attached straight to the gateway's node port with an owner-only enrollment token file (no bridge).
   It uses an already-pulled model, warms it before testing, and exercises scripts/e2e_check.py:
   node registration, auth failures, OpenAI and Ollama APIs, non-streaming and streaming responses,
   usage, tool-call round trip and job status. Each language is a separate host process, not a container.
4. **stack-up** starts the separate root application stack (web frontend, Go gateway and Ollama).
   It does not start a P2P node; use docker-node, docker-p2p or matrix for that.

Equivalent native commands remain available:

```powershell
.\scripts\test-all.ps1
.\scripts\e2e-matrix.ps1 -Nodes python,ts,go,rust,cpp -Model granite4:3b
```

```bash
bash scripts/test-all.sh
bash scripts/e2e-matrix.sh --gateways go --nodes all --model granite4:3b
```

test-all --e2e (PowerShell -E2e) runs the focused Go gateway x all-node matrix.
Use test-all.sh --e2e-all or test-all.ps1 -E2e -AllGateways for the full 20-combination matrix.
The live matrix binds test services to loopback, creates per-run random credentials and temporary
node identities, and removes private identity files after the run. Logs are retained in the OS temp
directory; remove that directory after diagnosis if it is no longer needed.

### Real Ollama prerequisites

Install Ollama on the host, start its service, and pull the model once:

```bash
ollama pull granite4:3b
ollama list
```

Then run python scripts/p2p.py matrix --model granite4:3b on Windows, or bash scripts/p2p.sh matrix --model granite4:3b on Linux/macOS. The docker-p2p command instead pulls and warms its model inside the dedicated Ollama container. The matrix uses
OLLAMA_HOST or --ollama-url to locate the host service. No model is downloaded by the matrix.
For a remote Ollama endpoint, keep it on a trusted network and use an authenticated TLS endpoint;
do not expose an unauthenticated Ollama listener to the public internet.

The cross-language matrix is a single-host integration test: each node process is separate, but all
services and Ollama are on the same development host. It is not a multi-machine network test.

## Local checks without GitHub Actions

`scripts/local_ci.py` runs the old CI checks (listed in `scripts/local-ci.json`) on the owner's PC and
posts the results to pull requests as commit statuses `local-ci` and `local-ci/<check>`, because Actions
cannot start jobs on this account. `python scripts/local_ci.py check-config`, then
`python scripts/local_ci.py once --dry-run --max 1`. Tests: `scripts/test_local_ci.py`. Every option:
[docs/commands/local-ci.md](../docs/commands/local-ci.md); design: [docs/features/local-ci.md](../docs/features/local-ci.md).
