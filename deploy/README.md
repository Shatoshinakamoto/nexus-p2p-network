# deploy: every Docker file of P2P-AI

This folder holds the Compose stacks, Dockerfiles and helper scripts that run P2P-AI in containers. **Start with the
Docker guide, [dockers.md](../dockers.md)**, which walks through each setup step by step. This page is the map: what
every file here is for. The second half documents the component dev stack, `compose.yml`.

Paths in this folder are fixed: the gateways, nodes, scripts, CI and the SAST baseline name them, so files are not moved
between folders. New files go in the group below that fits them.

## Which stack is which

| Stack | Files | For | Guide |
|---|---|---|---|
| Peer node | [`peer-node/`](peer-node/README.md) | lending a computer to a gateway elsewhere | [dockers.md section 4](../dockers.md#4-lend-your-computer-the-peer-node) |
| Peer gateway | [`gateway/`](gateway/README.md) | hosting a network with TLS and node approval | [dockers.md section 5](../dockers.md#5-host-a-network-the-peer-gateway) |
| Everything bundle | [`everything/`](everything/README.md) plus the root `docker-compose.yml` | one machine, local HTTPS | [dockers.md section 6](../dockers.md#6-everything-on-one-machine-with-local-https) |
| Development stack, real Ollama | the root `docker-compose.yml`, profile `p2p-node` | contributors | [dockers.md section 7](../dockers.md#7-the-development-stack-with-a-real-ollama) |
| Component dev stack, mock Ollama | `compose.yml` | fast wiring checks | [below](#the-component-dev-stack) |
| Sharded inference test | [`sharded/`](sharded/README.md) | one model split across two containers | [p2p-docker-sharded](../docs/commands/p2p-docker-sharded.md) |
| Volunteer all-in-one (experimental) | [`volunteer/`](volunteer/README.md) | one folder for volunteers: node, optional own gateway, GPU or host Ollama, Linux sandbox, web tools, isolation checked at start | [feature guide](../docs/features/volunteer-all-in-one.md) |

## Every file in this folder

**Compose files.** `compose.yml` is the component dev stack. Each `compose.<name>.yml` is an overlay on it.

| File | What it does | Docs |
|---|---|---|
| `compose.yml` | Gateway, one node, a mock Ollama; profiles `test`, `sandbox`, `web`, `webtest`, `toolkits`, `autopilot` | [below](#the-component-dev-stack), [deploy-compose](../docs/configuration/deploy-compose.md) |
| `compose.ollama.yml` | A real Ollama instead of the mock | [gpu-ollama](../docs/tutorials/gpu-ollama.md) |
| `compose.ollama-port.yml` | Publishes the bundled Ollama on `127.0.0.1:11500` for the host's `ollama` command | [gpu-ollama](../docs/tutorials/gpu-ollama.md) |
| `compose.host-ollama.yml` | Uses the Ollama installed on the host, through the Ollama guard | [host-ollama](../docs/features/host-ollama.md) |
| `compose.egress.yml` | Checks the egress proxy and web runner on their own | [compose-egress](../docs/configuration/compose-egress.md) |
| `compose.multi.yml` | Test: a second node with its own mock | [compose-multi](../docs/configuration/compose-multi.md) |
| `compose.negative.yml` | Test: forged and replayed traffic, a rogue gateway | [compose-negative](../docs/configuration/compose-negative.md) |
| `compose.restart.yml` | Test: restarts and key rotation | [compose-restart](../docs/configuration/compose-restart.md) |
| `compose.federation.yml` | Test: a federation hub and two member gateways | [compose-federation](../docs/configuration/compose-federation.md) |
| `compose.load.yml` | Test: load and soak on two nodes | [compose-load](../docs/configuration/compose-load.md) |
| `connectors/github.example.json` | Example connector allow-list for GitHub's read-only remote MCP server (not read by default; copy and fill in) | [files/connectors](../docs/files/connectors.md) |

**Folders.**

| Folder | What it holds |
|---|---|
| [`peer-node/`](peer-node/README.md) | The volunteer node stack, its GPU, host-Ollama and OS-image overlays, and `setup.sh` / `setup.ps1` |
| [`volunteer/`](volunteer/README.md) | The all-in-one volunteer stack (experimental): one compose file with profiles, GPU, remote-gateway and mock overlays, `setup.sh` and the isolation probe |
| [`gateway/`](gateway/README.md) | The public gateway stack and its feature presets |
| [`everything/`](everything/README.md) | The local-HTTPS overlay and its setup scripts |
| [`gpu/`](gpu/README.md) | NVIDIA and AMD overlays for the dev stacks |
| [`sharded/`](sharded/README.md) | The two-container sharded inference test |
| [`ingress/`](ingress/README.md) | Go source of the ingress proxy and its local certificate tool |
| [`toolkits/`](toolkits/README.md) | The MCP toolkit registry: one JSON file per toolkit |
| [`requirements/`](requirements/README.md) | Hash-pinned Python packages for the images |
| [`postgres/`](postgres/README.md) | The PostgreSQL schema for later; nothing loads it yet |

**Dockerfiles.** The build context is always the repository root.

| File | Image |
|---|---|
| `Dockerfile.gateway` | The Go reference gateway |
| `Dockerfile.gateway.go` | The same Go gateway, picked by `GATEWAY_LANG=go` (the only value since ADR-031) |
| `Dockerfile.node.<lang>` | A node picked by `NODE_LANG`: `go`, `python`, `rust`, `typescript`, `cpp` |
| `Dockerfile.node` | Test tools: the mock Ollama and the smoke tests (`p2p-ai/node:dev`) |
| `Dockerfile.sandbox` | The sandbox runner, small base |
| `Dockerfile.sandbox.dev-<toolkit>-<os>` | The sandbox runner with a toolkit (`core`, `data`, `systems`, `web`) on Debian 12, UBI 9 or Ubuntu 26.04 |
| `Dockerfile.web` | The web runner for `web_fetch` |
| `Dockerfile.compose-broker` | The compose broker `p2pcompose`: runs gateway-signed compose tests on the volunteer's engine; the only holder of the engine socket, no network ([guide](../docs/features/compose-broker.md)) |
| `Dockerfile.windows-vm` | The Windows VM of the "with Windows" release: dockur/windows pinned by digest, our entry wrapper and first-logon script ([guide](../docs/features/volunteer-windows-vm.md)) |
| `Dockerfile.egress` | The egress proxy |
| `Dockerfile.ingress` | The ingress proxy |
| `Dockerfile.ollama-guard` | The allow-listing proxy in front of a host Ollama |
| `Dockerfile.ollama-dev` | The pinned Ollama with development models baked in |
| `Dockerfile.stage` | A sharded runtime stage with real GGUF compute |

**Scripts and data.**

| File | What it does |
|---|---|
| `generate_env.py` | Writes random secrets to an owner-only `.env`; never overwrites ([generate-env](../docs/commands/generate-env.md)) |
| `node-native-entrypoint.sh` | Entry point of every node image: checks `P2P_NODE_*`, writes `node.json` ([node-entrypoint](../docs/commands/node-entrypoint.md)) |
| `probe-platform.sh` | Reports a sandbox image's OS and tools for the node's capability record |
| `apt-install-pinned.sh` | Installs Debian and Ubuntu packages from a dated snapshot ([os-package-pinning](../docs/files/os-package-pinning.md)) |
| `ollama_guard.py` | The Ollama guard ([API](../docs/api/node-local.md#ollama-guard)) |
| `mock_ollama.py` | Test only: a deterministic Ollama stand-in |
| `rogue_gateway.py` | Test only: a gateway that sends forged jobs, for the negative test |
| `fed_init.py` | Test only: a throw-away certificate authority for the federation test |
| `smoke.py`, `smoke_*.py` | Smoke tests for each stack: base, multi, negative, restart, federation, web, toolkits, autopilot |
| `autopilot_evals.py` | Test only: the Autopilot eval tasks ([autopilot-evals](../docs/files/autopilot-evals.md)) |
| `ollama-models.json` | Candidate models for `scripts/ollama_models.py` ([ollama-models](../docs/files/ollama-models.md)) |
| `toolcall-tasks.json` | Tool-calling tasks for the scorecard ([toolcall-tasks](../docs/files/toolcall-tasks.md)) |

## The component dev stack

Reproducible **development/integration** deployment of the existing components: the Go gateway (`P2P-AI-Gateways/Go`)
with its built-in node attachment, one P2P node (`P2P-AI-Nodes/<language>`, picked with `NODE_LANG`) and a
**test-only mock Ollama** (reuses `P2P-AI-Nodes/Python/tests/mocks.py`). It is *not* a public/volunteer-network deployment
and has **no GPU support**: the node advertises CPU only, and the mock proves API wiring, not model quality or hardware
inference. The other stacks are in the table at the top of this page.

```mermaid
flowchart LR
  C[client / smoke] -->|HTTP :8080 loopback| G[gateway]
  N[node] -->|NODE-SPEC, outbound to :8090| G
  G -. public key only, gateway_pub volume .-> N
  N --> O[mock-ollama]
```

Until 2026-11-07 this stack also ran a `bridge` (NodeBridge) and a `bridge-keygen` container. The Go gateway now accepts
nodes on its own node port (`GATEWAY_NODE_LISTEN`, 8090), signs jobs with its own Ed25519 key and writes the public half
to the `gateway_pub` volume, so both containers are gone.

### Use
```
python deploy/generate_env.py                      # random secrets -> deploy/.env (0600, git-ignored)
docker compose -f deploy/compose.yml --env-file deploy/.env up --build --wait
docker compose -f deploy/compose.yml --env-file deploy/.env --profile test run --rm smoke
docker compose -f deploy/compose.yml --env-file deploy/.env --profile test down --volumes
```
With node approval: `GATEWAY_NODE_REQUIRE_APPROVAL=true` in front of both the `up` and the `run` command.
Another node language: `NODE_LANG=go docker compose -f deploy/compose.yml --env-file deploy/.env up --build --wait`
(`python` default, `go`, `rust`, `typescript`, `cpp`). `python scripts/p2p.py docker-node` runs the same steps.

The gateway API is published on `127.0.0.1:8080` only; use the admin key from `deploy/.env` against `/v1/status`,
`/v1/admin/keys`. The node port 8090 is not published; check attached nodes with
`docker compose -f deploy/compose.yml --env-file deploy/.env exec gateway wget -q -O - http://127.0.0.1:8090/health`.

### Configuration
| Variable | Required | Purpose |
|---|---|---|
| `GATEWAY_ADMIN_KEY`, `GATEWAY_ENROLL_TOKEN`, `GATEWAY_SIGNING_KEY` | yes (no default; compose fails if empty) | Gateway admin key, node enrollment token (the node presents it on `hello`), HMAC signing key. Each is at least 16 characters; the gateway and the node entrypoint reject shorter values. |
| `P2P_MODEL` | no (`mock-model:1b`) | Model advertised by mock Ollama and served by the node. |
| `NODE_LANG` | no (`python`) | Node image: `deploy/Dockerfile.node.<lang>`. |
| `P2P_NODE_MAX_CPU_UTIL_PCT` | no (`100` here) | See [Node overload threshold](#node-overload-threshold). |
| `P2P_NODE_MAX_RAM_UTIL_PCT` | no (`100` here) | Same for host RAM use; see [Node overload threshold](#node-overload-threshold). |
| `P2P_NODE_RAM_GB` | no (`4` here) | RAM the node advertises for models. The node container itself is limited to 512 MiB, and the gateway sizes a model against 80% of a CPU node's RAM (a 1b model needs 1.6 GB), so the node must not report its own limit. 4 fits the mock's `mock-model:1b`; raise it with `P2P_MODEL` for larger names. |
| `GATEWAY_NODE_REQUIRE_APPROVAL` | no (`false`) | `true` turns on node approval in the gateway and tells the smoke to test it: the new node must get no work (503), is approved with small limits, must be routed with those limits rather than its claim, answers a chat, and is revoked. Approvals are kept in memory in this stack. See `docs/features/node-approval.md`. |

Node variables (`P2P_NODE_*`) are read by `deploy/node-native-entrypoint.sh`, documented in `docs/commands/node-entrypoint.md`.

### Security
- Fail closed: missing secrets abort `compose config/up` (`${VAR:?}`); the gateway and the node entrypoint validate their own config and exit before serving.
- Secrets only via environment; images contain none. Containers run non-root (UID 10001), `cap_drop: ALL`, `no-new-privileges`, read-only rootfs. The gateway needs no added capability.
- The gateway's node-signing key is created owner-only on the gateway-only `gateway_data` volume; the node mounts only the public key (`gateway_pub`, read-only at `/keys`). The node keeps its own identity key on its own `node_data` volume.
- The node verifies every job's Ed25519 signature, gateway id, expiry and one-time nonce before running it (NODE-SPEC section 6).
- `GATEWAY_ALLOW_PRIVATE_NODES=false`: no HTTP-registered node may point the gateway at a private address, checked on every connection (SSRF, CWE-918; [node endpoint guard](../docs/features/node-endpoint-guard.md)). Attached nodes are never called back.
- **INSECURE - DEV ONLY:** plaintext HTTP between containers (`GATEWAY_ALLOW_INSECURE_HTTP=true`), required by the gateway for a non-loopback bind, and the enrollment token passed to the node as an environment value (the entrypoint moves it to an owner-only tmpfs file and removes it from the node's environment, but `docker inspect` still shows it). Use TLS (`P2P-AI-Gateways/docs/TLS.md`) and a token file for anything beyond local development.

### Verification
On 2026-11-07 this stack passed its smoke (9/9: gateway health, exactly one attached node, model advertised, unauthenticated and wrong-key requests refused, completion routed gateway -> node -> Ollama, key revocation) with each of the five node images on Windows 11 / Docker Desktop. That run used its own project name and left out the `127.0.0.1:8080` host port, which another local stack was using; the smoke reaches the gateway over the Compose network.

On 2026-11-08 (commit `ca0e152`, same machine and method) the smoke, now with the hardware check, passed 11/11 with each of the five node images, and 16/16 with each image when `GATEWAY_NODE_REQUIRE_APPROVAL=true` (the node gets no work before approval, is approved with small limits, is routed with those limits instead of its claim, answers a chat, and leaves routing when the approval is revoked).

### Limitations / troubleshooting
- No GPU/CUDA/ROCm, no real model; real Ollama is covered by the root stack (`scripts/p2p.py docker-p2p`).
- Base images are pinned by digest, and the Python images install only the hash-pinned locks in `deploy/requirements/` (no test packages). CI scans every built image with trivy. See `docs/features/ci-security-scanning.md` and `docs/files/deploy-requirements.md`.
- Stack not healthy: `docker compose -f deploy/compose.yml logs <service>`. "required variable ... missing": run `generate_env.py`.
- Smoke reports the node missing: check `logs node` for an exit code 2 (a bad `P2P_NODE_*` value, named in the message) and `logs gateway` for `hello refused`.

### CI
`.github/workflows/ci-cd.yml` job `component-stack` asserts fail-closed behaviour, builds the stack, runs `smoke`, and tears down.
The same workflow runs the per-language unit/integration suites (Go, Rust, C++, TypeScript, Python). GitHub Actions minutes are used up since 2026-11-02, so these runs happen
by hand on a maintainer's Docker host for now.

NodeBridge (`Dockerfile.bridge`, `bridge_keygen.py`, `requirements/bridge.*`) and the Python, Rust and TypeScript gateway
images were removed on 2026-11-17 (ADR-031); the Go gateway is the only gateway.

### Node overload threshold
`P2P_NODE_MAX_CPU_UTIL_PCT` (default in this stack: `100`, allowed 1-100) sets the node's CPU overload threshold. The node measures load as 1-minute loadavg / CPU count, so on a host that just built the images (CI runners) the normal 95% default would refuse jobs. Use a lower value to exercise the overload policy. Production nodes should keep the default.
`P2P_NODE_MAX_RAM_UTIL_PCT` (default in this stack: `100`) does the same for host RAM use: above it the node refuses new model loads and jobs. Production nodes keep the node default of 95.
