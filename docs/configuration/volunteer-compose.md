# `deploy/volunteer/compose.yml`, its overlays and `.env`

Configuration of the all-in-one volunteer stack ([features/volunteer-all-in-one.md](../features/volunteer-all-in-one.md)).
Added 2026-11-12.

## Location, format and load order

| File | Format | What it is |
|---|---|---|
| `deploy/volunteer/compose.yml` | Compose YAML | every service, each under a profile; networks; secrets; volumes |
| `deploy/volunteer/compose.nvidia.yml` | Compose YAML overlay | one NVIDIA GPU reserved for `ollama` |
| `deploy/volunteer/compose.amd.yml` | Compose YAML overlay | the ROCm Ollama image and `/dev/kfd`, `/dev/dri` with the host's render and video groups (Linux only) |
| `deploy/volunteer/compose.remote-gateway.yml` | Compose YAML overlay | remote gateway: the `gateway-relay` service (the node's only way out, to the gateway's `host:port`), the `relay_internal` network, the node's `P2P_NODE_GATEWAY_PROXY`, and `probe-relay` |
| `deploy/volunteer/compose.mock-ollama.yml` | Compose YAML overlay | **TEST-ONLY**: `ollama-mock` (the project's mock Ollama) instead of a model |
| `deploy/volunteer/compose.docker-tests.yml` | Compose YAML overlay | the compose broker (`compose-broker`, profile `docker-tests`), its socket volume `compose_sock`, and the node's `P2P_NODE_COMPOSE_SOCKET` (added 2026-11-12; see "Docker tests overlay" below) |
| `deploy/volunteer/compose.spaces.yml` | Compose YAML overlay | the own gateway hands out workspaces and serves their previews on `127.0.0.1:8095` (added 2026-12-26; see "Workspaces overlay") |
| `deploy/volunteer/compose.windows.yml` | Compose YAML overlay | the "with Windows" release: `windows-egress`, `windows-prepare` (profile `windows-prepare`), `windows`, `windows-bridge` and `p2p-node-windows` (profile `windows`), `probe-windows`, `probe-windows-prep`, the networks `win_internal`, `win_prep`, `win_out`, the volumes `windows_storage`, `node_windows_data`, `windows_sock` and the secret `windows_password` (added 2026-11-12; see "Windows VM overlay" below) |
| `deploy/volunteer/compose.windows-remote.yml` | Compose YAML overlay | with a remote gateway and `--windows`: the Windows node's way to the gateway relay (`relay_internal`, `P2P_NODE_GATEWAY_PROXY`), nothing more; setup lists it after `compose.remote-gateway.yml` and `compose.windows.yml` (added 2026-11-12, part 3a) |
| `deploy/volunteer/compose.windows-host.yml` | Compose YAML overlay | **EXPERIMENTAL**, Docker Desktop on Windows only: Windows jobs on the host computer through the Codex sandbox (ADR-036): `windows-host-bridge`, `p2p-node-windows-host`, the network `winhost_out`, the volumes `windows_host_sock` and `node_windows_host_data`; added by `setup.sh --windows-jobs codex-elevated` (ADR-037 P2) or by hand to `COMPOSE_FILE` (added 2026-11-30; see "Windows host runner overlay" below) |
| `deploy/volunteer/compose.windows-host-local.yml` | Compose YAML overlay | with `compose.windows-host.yml` and this computer's own gateway (`setup.sh --windows-jobs codex-elevated`): sets `GATEWAY_ACCEPT_HOST_RUNNERS=true` on the gateway so it accepts the Codex runner's isolation `host-os`. Policy-only runners and public or master code on host runners stay refused. Added 2026-11-30 (found in the PC click-through, ADR-037 P2) |
| `deploy/volunteer/compose.windows-host-remote.yml` | Compose YAML overlay | with a remote gateway and `compose.windows-host.yml`: the host-runner node's way to the gateway relay (`relay_internal`, `P2P_NODE_GATEWAY_PROXY`), nothing more; list it after `compose.remote-gateway.yml` and `compose.windows-host.yml` (added 2026-11-30) |
| `deploy/volunteer/compose.upstreams.yml` | Compose YAML overlay | **EXPERIMENTAL** (ADR-039 M1c, added 2026-12-02): with a remote gateway and `setup.sh --also-join`: the node's `P2P_NODE_UPSTREAMS_FILE=/gateway/upstreams.json`, `P2P_NODE_UPSTREAM_MODE`, `P2P_NODE_HELP_DEV_ORCHESTRATORS` and the secrets `upstream_token_1`..`7`; no new network, port, capability or mount; setup lists it after `compose.remote-gateway.yml` |
| `deploy/volunteer/compose.gateway-sandbox.yml` | Compose YAML overlay | **EXPERIMENTAL** (ADR-037 P3, added 2026-12-01): the gateway's own Linux runner, profile `gateway-sandbox`: `gateway-sandbox` (`p2psandbox`, no network) and the volume `gateway_sandbox_sock`; always with one of the two files below (see "Gateway sandbox overlay") |
| `deploy/volunteer/compose.gateway-sandbox-node.yml` | Compose YAML overlay | with `compose.gateway-sandbox.yml` (`setup.sh --gateway-sandbox tools-node`, P3a): `p2p-node-gateway-tools` (the Go node with `P2P_NODE_ROLE=tools` on `gw_internal`) and its key volume `gateway_tools_data` (named by `P2P_GATEWAY_TOOLS_VOLUME`) |
| `deploy/volunteer/compose.gateway-sandbox-local.yml` | Compose YAML overlay | with `compose.gateway-sandbox.yml` (`setup.sh --gateway-sandbox local`, P3b): `GATEWAY_SANDBOX=local` and its settings on the `gateway` service, the runner's socket and the local CA certificate mounted read-only, memory 1 GiB |
| `deploy/volunteer/compose.podman.yml` | Compose YAML overlay | added by `setup.sh` on Podman only (2026-11-21): the sandbox's `/work` and `/tmp` tmpfs mounts with Podman's `U` option (chown to the container user) instead of `uid=`/`gid=`, which Podman refuses; size, modes, `nosuid`, `nodev` and `noexec` on `/tmp` stay the same ([features/container-engines.md](../features/container-engines.md)) |
| `deploy/volunteer/.env` | `KEY=value` lines | written by `setup.sh`; no secret; gitignored |
| `deploy/volunteer/secrets/` | one file per secret | `enroll_token`, `admin_key`, `signing_key`, and `windows_password` with `--windows`; folder 0700; gitignored |
| `deploy/volunteer/gateway/` | public files | `ca.pem` (own gateway) or the remote gateway's `gateway_public_key_hex` and optional `ca.pem`; gitignored |
| `deploy/volunteer/tls/` | PEM | `ca/` (local CA; the key is never mounted) and `server/` (mounted read-only into the gateway); gitignored |

Compose reads `.env` from the folder it runs in. `COMPOSE_FILE` (joined with `COMPOSE_PATH_SEPARATOR=:`) lists the
compose file and overlays, and `COMPOSE_PROFILES` the profiles, so `docker compose up -d` in the folder starts the
set setup chose. A variable in the shell environment overrides the same key in `.env`. To change a setting, edit
`.env` and run `docker compose up -d` (Compose recreates the changed services), or run `setup.sh --force` to start
over with new secrets. Run Compose commands without `--profile`: that flag replaces `COMPOSE_PROFILES`.
On Podman use `podman compose` in place of `docker compose` (same files, Docker Compose v2 provider).

## Profiles

| Profile | Services | Turned on by |
|---|---|---|
| `ollama` | `ollama` | setup, when the bundled Ollama is used (CPU, NVIDIA, AMD on Linux) |
| `init` | `model-init` (one-shot model download and warm-up) | setup runs it once with `--profile init run` |
| `host-ollama` | `ollama-guard` | `--ollama host`, or setup's default `--ollama auto` when an Ollama answers on this host |
| `gateway` | `gateway` | `--role both` (the default) and `--role gateway` |
| `linux` | `sandbox` | `--linux` other than `off` (default `base`) |
| `web` | `web`, `egress` | `--web docs` or `--web open` |
| `probe` | `probe-backend`, `probe-gateway`, `probe-web`, `probe-relay` (remote overlay), `probe-windows` (Windows VM overlay) | setup runs them after start |
| `docker-tests` | `compose-broker` (Docker tests overlay) | `--docker-tests` or `--spaces` (sections "Docker tests overlay" and "Workspaces overlay") |
| `universal` | `universal`, `p2p-node-universal` (universal sandbox overlay) | `--universal` (section "Universal sandbox overlay", added 2026-11-30) |
| `offline-lab` | `lab-sandbox`, `p2p-node-lab` (offline security lab overlay) | `--offline-lab` (section "Offline security lab overlay", added 2026-12-09, EXPERIMENTAL) |
| `windows-prepare` | `windows-egress`, `windows-prepare` (Windows VM overlay) | setup runs them once, in the foreground, with `--profile windows-prepare`; never in `COMPOSE_PROFILES` |
| `windows` | `windows`, `windows-bridge`, `p2p-node-windows` (Windows VM overlay) | `--windows` (section "Windows VM overlay") |
| `probe-windows-prep` | `probe-windows-prep` (Windows VM overlay) | setup runs it before the prepare step |

`p2p-node`, `ollama-mock` (overlay) and `gateway-relay` (remote overlay) have no profile. `p2p-node` runs
`P2P_NODE_SCALE` copies (`scale`, default 1): `setup.sh --role gateway` writes `0`, so a gateway-only machine runs no
node (added 2026-11-15). A `.env` from an older setup has no `P2P_NODE_SCALE` and keeps one node.

## Networks

| Network | Kind | Members | Why |
|---|---|---|---|
| `backend` | internal, `inhibit_ipv4` | node, Ollama or guard or mock, `model-init`, `probe-backend` | inference calls |
| `gw_internal` | internal, `inhibit_ipv4` | node, `p2p-node-windows` (Windows VM overlay), gateway (alias `gateway`), `probe-gateway` | the nodes attach to their own gateway |
| `web_internal` | internal, `inhibit_ipv4` | web runner, egress proxy, `probe-web` | web fetches go only to the proxy |
| `gateway_public` | bridge | gateway | needed to publish 8080 and 8090 |
| `relay_internal` | internal, `inhibit_ipv4` (remote overlay) | node, `p2p-node-windows` (with `compose.windows-remote.yml`), `gateway-relay`, `probe-relay` | the nodes' tunnel requests go only to the relay |
| `gateway_egress` | bridge (remote overlay) | `gateway-relay` | the relay reaches the remote gateway's `host:port` and nothing else (before 2026-11-12 the node itself joined this bridge) |
| `reach_internal` | internal, `inhibit_ipv4` (relay overlay, `setup.sh --relay`) | gateway, `reach-agent` | the connectivity agent forwards relayed nodes to the gateway's node port only |
| `reach_out` | bridge (relay overlay) | `reach-agent` | the agent's outbound TLS tunnel to the relay |
| `model_egress` | bridge | `model-init` | one-shot model download |
| `host_access` | bridge | `ollama-guard` | `host.docker.internal` only (the guard refuses other upstreams) |
| `web_out` | bridge | egress proxy | public addresses on ports 80 and 443 |
| `win_internal` | internal, `inhibit_ipv4` (Windows VM overlay) | `windows`, `windows-bridge`, `probe-windows` | the running VM: no route out. No node joins it: the Windows node reaches the VM's runner through `windows-bridge`, which listens on a Unix socket only (part 3a) |
| `win_prep` | internal, `inhibit_ipv4` (Windows VM overlay) | `windows-prepare`, `windows-egress`, `probe-windows-prep` | the one-time download goes only to the Microsoft-only proxy |
| `win_out` | bridge (Windows VM overlay) | `windows-egress` | Microsoft's public download hosts on port 443 |

**Resolver bound (2026-11-16).** `p2p-node` and `p2p-node-windows` set `dns_opt: ["timeout:1", "attempts:2"]`: every name they resolve is a service of this stack (the gateway, Ollama or its guard, the gateway relay, which resolves a remote gateway itself), so a lookup of a stopped container's name fails in about 2 s instead of 4 to 8 s on Docker Desktop, and the node's backend breaker opens sooner after the Ollama container dies. Never copy it to a container that resolves public names. `scripts/test_node_dns_opt.py` checks it.

**Security:** `inhibit_ipv4` leaves an internal bridge without a host address, so containers on it reach each other
and nothing else, not even services on the host (NIST SC-7). Never remove it; setup refuses a stack whose internal
network has a host address. The sandbox and the compose broker use `network_mode: none`. Test stacks the broker
starts get their own internal networks (`p2pct-<id>-<name>`), which no service of this stack joins.

## Settings in `.env`

Written by setup unless marked "optional". Values must never be secrets; secrets are the files in `secrets/`.

### Compose and identity

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `COMPOSE_FILE` | list | `compose.yml` | the files above, `:`-separated | yes | compose file and overlays | the mock overlay is test-only |
| `COMPOSE_PATH_SEPARATOR` | char | `:` | `:` | yes | separator for `COMPOSE_FILE` | none |
| `COMPOSE_PROFILES` | list | set by setup | the profiles above | yes | what runs | keep `probe` off here; setup runs probes on demand |
| `P2P_NODE_SCALE` | integer | `1` | `0` or `1` | no | how many `p2p-node` containers run; `setup.sh --role gateway` writes `0` (added 2026-11-15) | `0` means no node on this machine; the gateway still serves other machines' nodes |
| `P2P_NODE_NAME` | string | `volunteer-node` | `[A-Za-z0-9._-]{1,64}` | yes | node name shown to the gateway | not secret |
| `P2P_GATEWAY_ID` | string | `volunteer-gw` | `[A-Za-z0-9._-]{1,64}` | yes | gateway id; jobs signed for another id are refused | binds signatures to one gateway (CWE-345) |
| `P2P_CONTAINER_ENGINE` | string | the engine setup picked | `docker`, `podman` | yes (written by setup) | the engine setup used (`--engine`, added 2026-11-21); read by the desktop app for Start, Stop, Status and the NAT check, not by any container | allow-listed in setup.sh and in the app (`core/src/engine.rs`); any other value is ignored and the app falls back to `auto` (CWE-78, CWE-88) |
| `P2P_PUBLIC_HOST` | string | empty | DNS name or IPv4 (`--public-host`) | no | the name other machines' nodes reach this gateway by; read by no container, only by the desktop app to write join files (`https://<host>:8090`). Added 2026-11-16 | public information, no secret; a wrong value only makes join files that nodes cannot use |
| `P2P_GATEWAY_NODE_URL` | URL | `https://gateway:8090` | `https://host[:port]` | yes | node address of the gateway | `https` only (CWE-319) |
| `P2P_GATEWAY_PUBKEY_PATH` | path | `/keys/gateway_public_key_hex` (own), `/gateway/gateway_public_key_hex` (remote) | those two | yes | where node, sandbox and web runner read the gateway's public key | read-only mounts |
| `P2P_NODE_TLS_CA_FILE` | path | `/gateway/ca.pem` (own), empty (remote) | a path under `/gateway` or empty | no | CA that signs the gateway certificate | verification stays on (CWE-295) |
| `P2P_NODE_TLS_PIN_SHA256` | hex list | empty | 64 lower-case hex, or up to four separated by commas | no | pin of the remote gateway's leaf certificate, plus backups for a rotation | extra binding against a mis-issued certificate; keep backup keys as safe as the live one |

### Ollama and the node

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `P2P_NODE_OLLAMA_URL` | URL | `http://ollama:11434` | `http://ollama:11434`, `http://ollama-guard:11434`, `http://ollama-mock:11434` | yes | which Ollama the node calls | all on `backend` only |
| `P2P_NODE_MODELS` | list | the hardware profile's model | up to 8 names, comma-separated | yes | models served and downloaded once (with the own gateway on `gpu-large` and up, the embedding model too) | the node never pulls a model a job asks for |
| `P2P_HARDWARE_PROFILE` | string | `auto` result | `cpu`, `gpu-small`, `gpu-large`, `unified-64`, `unified-128` | no | the profile setup used (`setup.sh --hardware`); a record only, nothing reads it | none |
| `P2P_OLLAMA_CONTEXT_LENGTH` | number | empty (Ollama default) | 8192, 16384, 32768 from setup | no | bundled Ollama's `OLLAMA_CONTEXT_LENGTH`, the context per task | none; more context uses more memory |
| `P2P_OLLAMA_NUM_PARALLEL` | number | empty | 1 to 4 | no | bundled Ollama's `OLLAMA_NUM_PARALLEL` (tasks at once) | none; each slot reserves its own cache |
| `P2P_NODE_CONCURRENCY_FROM_OLLAMA` | 0/1 | `0` | `0`, `1` | no | 1 makes the Go node take `max_concurrent_jobs` from `OLLAMA_NUM_PARALLEL` (ADR-048 A7); setup.sh writes 1 with the bundled Ollama and a profile value | none; it sizes a queue (the node checks 1 to 64) |
| `P2P_OLLAMA_FLASH_ATTENTION` | string | empty | empty or `1` | no | bundled Ollama's `OLLAMA_FLASH_ATTENTION` | none |
| `P2P_OLLAMA_KV_CACHE_TYPE` | string | empty (f16) | empty or `q8_0` | no | bundled Ollama's `OLLAMA_KV_CACHE_TYPE` | none |
| `P2P_OLLAMA_MEM_GB` | number | 8 | 10, 12, 32 or 64 from setup | no | memory cap of the bundled Ollama and its model download (CIS Docker 5.10) | keep it at the profile's value or lower |
| `P2P_HOST_OLLAMA_NUM_CTX` | number | empty (off) | 2048 to 262144 | no | `ollama-guard`'s `GUARD_NUM_CTX`: the context per task written into every chat and generate call to the host Ollama, also its num_ctx cap | set only by setup; the node cannot raise it |
| `GATEWAY_CONTEXT_POOL` | bool | `false` | `true`, `false` | no | the own gateway's context pool, on when the profile has an embedding model | no new exposure |
| `GATEWAY_CONTEXT_POOL_SIZE` | string | `standard` | `standard`, `large` | no | the own gateway's code search limits; `large` (100 to 500 MB repositories) is set by the `unified-64` and `unified-128` profiles and needs the pool on; read by the gateway from PR #496 on | more memory and disk for the index; bounded by the gateway's own caps |
| `P2P_EMBED_MODEL` | string | empty | a model name | no | the own gateway's `GATEWAY_CONTEXT_POOL_EMBED_MODEL`; one of `P2P_NODE_MODELS` | none |
| `P2P_NODE_GPUS` | string | empty or the NVIDIA claim | `vendor:model:vram_gb` or `none` | no | GPU claim for the gateway | a claim, not a credential |
| `P2P_RENDER_GID`, `P2P_VIDEO_GID` | integer | from `getent` (video 44) | host group ids | AMD only | groups for `/dev/kfd` and `/dev/dri` | no other device is passed |
| `P2P_OLLAMA_MEM_GB` | integer | `8` | 1 and up | optional | memory limit of `ollama` and `model-init`, and the node's RAM claim | resource cap (NIST SC-5) |
| `P2P_WARMUP_TIMEOUT_S` | integer | `600` | seconds | optional | warm-up time per model in `model-init` | none |
| `P2P_NODE_RAM_GB`, `P2P_NODE_CPU_CORES`, `P2P_NODE_MAX_CPU_UTIL_PCT` (95), `P2P_NODE_MAX_RAM_UTIL_PCT` (95), `P2P_NODE_HEARTBEAT_S` (5), `P2P_NODE_PLATFORM` (`auto`), `P2P_NODE_MCP_READ_ONLY` | various | as shown | as in [peer-node-compose.md](peer-node-compose.md) | optional | same meaning as for the peer node | same |
| `P2P_NODE_MCP_NODE_PATH` | path | empty, `/usr/local/bin/node` with `--dev-tools` | that path or empty | no | starts the workspace tool host in the Go node | tools run in the node's workspace only |
| `P2P_HOST_OLLAMA_URL` | URL | `http://host.docker.internal:11434` | that URL while host-only | optional | the guard's upstream | see next row |
| `P2P_HOST_OLLAMA_HOST_ONLY` | `0`/`1` | `1` | `0`, `1` | optional | `1`: the guard accepts only `host.docker.internal` as upstream | `0` allows a LAN address: **do not** unless you mean it (NIST SC-7) |
| `P2P_HOST_OLLAMA_ALLOW_CLOUD` | `0`/`1` | `0` | `0`, `1` | optional | allow Ollama cloud models through the guard | `1` sends prompts off the machine |
| `P2P_NODE_IMAGE`, `P2P_GATEWAY_IMAGE`, `P2P_OLLAMA_GUARD_IMAGE`, `P2P_SANDBOX_IMAGE`, `P2P_EGRESS_IMAGE`, `P2P_WEB_RUNNER_IMAGE` | image ref | the local `p2p-ai/*` tags | an image reference, by digest for releases | optional | which images run | pin by digest in releases (SLSA) |

### Linux sandbox and web tools

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `SANDBOX_TOOLKIT` | string | empty (base image) | `dev-core-debian12`, `dev-core-ubi9`, `dev-core-ubuntu2604` | no | toolkit image `p2p-ai/sandbox:<toolkit>` | same runner and limits in every image |
| `P2P_NODE_SANDBOX_SOCKET` | path | `/run/p2p-sandbox/sandbox.sock` with `linux` | that path or empty | no | node's socket to the runner | tmpfs volume, mode 0750 |
| `P2P_SANDBOX_MEM_GB` (1), `P2P_SANDBOX_CPUS` (1), `P2P_SANDBOX_MAX_WALL_S` (600), `P2P_SANDBOX_MAX_SESSION_S` (1800), `P2P_SANDBOX_IMAGE_DIGEST` | various | as shown | see [features/sandbox-runner.md](../features/sandbox-runner.md) | optional | runner limits | resource caps (NIST SC-5) |
| `P2P_NODE_WEB_SOCKET` | path | `/run/p2p-web/web.sock` with `web` | that path or empty | no | node's socket to the web runner | tmpfs volume, mode 0750 |
| `P2P_EGRESS_MODE` | string | `docs` | `docs`, `open` | no | documentation sites only, or any public site | `open` widens what jobs can read |
| `P2P_EGRESS_ALLOW_HOSTS`, `P2P_EGRESS_BLOCK_HOSTS`, `P2P_EGRESS_RATE_PER_MIN` (60), `P2P_EGRESS_MAX_MB_PER_DAY` (500) | various | as shown | see [compose-egress.md](compose-egress.md) | optional | proxy lists and limits | private addresses are refused regardless |

### Browser overlay (`compose.browser.yml`, `setup.sh --browser`)

`setup.sh --browser` (with `--web docs` or `--web open`) adds `compose.browser.yml` to `COMPOSE_FILE`. The `web`
service then runs the browser image (`deploy/Dockerfile.web`, target `browser`) and serves `web_browse`
([features/web-browse.md](../features/web-browse.md)). Its networks, user and hardening do not change.

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `P2P_WEB_BROWSER_IMAGE` | image | `p2p-ai/web-runner:browser-dev` | an image name, best with `@sha256:` | no | the browser image (a release names its digest) | pin by digest in production (CIS Docker 4.2) |
| `P2P_WEB_BROWSER_TIMEOUT_S` | integer | `60` | 20-120 | no | seconds for one browser job (start, page, steps, snapshot) | CWE-400 |
| `P2P_WEB_BROWSER_MAX_CONCURRENT` | integer | `1` | 1-4 | no | browser jobs at the same time; each is a whole Chromium (about 300 MB) | raise `P2P_WEB_BROWSER_MEM` with it (CWE-400) |
| `P2P_WEB_BROWSER_MEM` | size | `1g` | Docker memory size | no | memory and swap limit of the `web` service | a runaway page cannot take the host's memory |
| `P2P_EGRESS_BLOCK_HOSTS` | list | the list below | host names, `.domain` for a domain | no | hosts the proxy refuses in every mode | setting it **replaces** the default list; keep its entries |

Fixed in the overlay (not settings): `P2P_WEB_BROWSER=1`, `cpus: 2`, `pids_limit: 512`, `shm_size: 256m` (Chromium's
shared memory) and a tmpfs `/tmp` of 512 MB with `noexec,nosuid,nodev`: each job's HOME and profile, removed after the
job. SECURITY-WARNING: Chromium runs with `--no-sandbox` (accepted risk, [../SECURITY-LOG.md](../SECURITY-LOG.md)
2026-11-12); the container is the sandbox.

**Default block list.** Chromium calls Google services by itself even with Playwright's switches that turn background
networking off. The cloud test of 2026-11-12 saw the first three hosts below go through the proxy; the others are the
services the same builds are known to call. Mode `docs` refuses them anyway (not on its list); the default list refuses
them in mode `open` too, so the volunteer's connection is not used for them (privacy; NIST CM-7). Added 2026-11-12 by
the thread "Prebundle dev MCP tools and context pooling".

| Entry | Why |
|---|---|
| `accounts.google.com` | Chrome sign-in and account checks (seen in the cloud test) |
| `update.googleapis.com` | component updates (seen in the cloud test) |
| `connectivitycheck.gstatic.com` | network connectivity probe (seen in the cloud test) |
| `clients2.google.com` | component and extension update service |
| `.gvt1.com` | download hosts of component updates (a domain: all its subdomains) |
| `safebrowsing.googleapis.com` | Safe Browsing list updates |
| `optimizationguide-pa.googleapis.com` | optimization hints |
| `content-autofill.googleapis.com` | autofill field predictions |

To change it, set `P2P_EGRESS_BLOCK_HOSTS` in `.env` with the full list you want (the variable replaces the default).
Removing an entry lets Chromium reach that Google service through the volunteer's connection in mode `open`; adding
one is always safe. Changes go through the volunteer (it is their connection); the proxy refuses private addresses
whatever the list says.

### Docker tests overlay (`compose.docker-tests.yml`)

Lets the node run Docker compose tests on this machine's engine behind the compose broker
([features/compose-broker.md](../features/compose-broker.md)). Off unless `COMPOSE_FILE` lists the overlay **and**
`COMPOSE_PROFILES` holds `docker-tests`. `setup.sh --docker-tests` writes both, `P2P_DOCKER_SOCKET_GID` (read by
`p2pcompose --socket-gid`; 0 on Docker Desktop) and `P2P_COMPOSE_BROKER_IMAGE`, after checking for a Linux engine
26.0 or later; with `--dev-tools` it also sets `GATEWAY_COMPOSE_TESTS=true` for the own gateway. The steps by hand are
in the feature page, section 4. Added 2026-11-12 by the thread "Prebundle dev MCP tools and context pooling".

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `P2P_DOCKER_SOCKET_GID` | integer | none (setup writes it) | the numeric group of the engine socket, from `p2pcompose --socket-gid` | **yes** with the overlay (Compose stops with a message without it) | added to the broker's groups so it can open the socket | that group is root-equivalent; only the broker gets it (CIS Docker 5.31). On Docker Desktop it is 0 (root's group inside Docker's VM), still only for the broker, which has no network, no capabilities and a read-only root |
| `P2P_DOCKER_SOCKET` | path | `/var/run/docker.sock` | the engine's Unix socket on the host | no | mounted into the broker only | point it at a **rootless** engine's socket for less risk |
| `P2P_COMPOSE_BROKER_IMAGE` | image | `p2p-ai/compose-broker:dev` | an image name, best with `@sha256:` | no | the broker image (`deploy/Dockerfile.compose-broker`) | pin by digest in production (CIS Docker 4.2) |
| `P2P_COMPOSE_REGISTRIES` | list | `docker.io,ghcr.io,quay.io,registry.access.redhat.com` | 1-16 DNS names, no address, port or `localhost` | no | registries test images may come from | fewer is safer; see [files/compose-allowlist.md](../files/compose-allowlist.md) |
| `P2P_COMPOSE_MAX_SERVICES` | integer | `5` | 1-16 | no | services in one test | CWE-400 |
| `P2P_COMPOSE_MAX_TIMEOUT_S` | integer | `600` | 60-600 | no | longest test, pulls included | CWE-400 |
| `P2P_COMPOSE_MEMORY_BUDGET_MB` | integer | `4096` | 256-65536 | no | memory of all services of a test | keep it well below the machine's free memory (CWE-400) |
| `P2P_COMPOSE_CPU_BUDGET` | integer | `4` | 1-64 | no | CPUs of all services of a test | CWE-400 |
| `P2P_COMPOSE_DISK_BUDGET_MB` | integer | `2048` | 256-65536 | no | bytes the test's containers may write to their layers | CWE-400 |
| `P2P_COMPOSE_IMAGE_BUDGET_MB` | integer | `4096` | 256-65536 | no | size of all images of a test | CWE-400 |
| `P2P_COMPOSE_VOLUME_MB` | integer | `64` | 8-1024 | no | size of each tmpfs volume and mount (memory) | CWE-400 |
| `P2P_COMPOSE_KEEP_IMAGES` | `0`/`1` | `0` | `0`, `1` | no | `1` keeps pulled images as a cache | uses disk over time |

Fixed in the overlay (not settings): the broker's `network_mode: none`, `cap_drop: [ALL]`, `no-new-privileges`,
read-only root, `user: "10007:10001"`, `mem_limit` 128m (swap equal; `P2P_COMPOSE_BROKER_MEMORY`), `cpus` 0.5, `pids_limit` 64 (`P2P_COMPOSE_BROKER_PIDS`), core dumps off,
`P2P_COMPOSE_MAX_CONCURRENT` 1 (its default), `P2P_COMPOSE_ALLOW_NETWORK` unset (never set it), the gateway id and
public key the node uses, and the healthcheck `/p2pcompose --healthcheck`. The node gets
`P2P_NODE_COMPOSE_SOCKET=/run/p2p-compose/compose.sock` ([commands/node-entrypoint.md](../commands/node-entrypoint.md))
and the socket volume read-only. The volume `compose_sock` is tmpfs, 1 MB, owned by 10007 with group 10001 and mode
0750: the node's group can open the socket, nobody else. SECURITY-WARNING: the broker mounts the engine socket
(accepted risk, [../SECURITY-LOG.md](../SECURITY-LOG.md) 2026-11-12 "compose broker"); `scripts/compose-hardening-check.py`
allows that mount for this service only, and only with `network_mode: none`.

### Workspaces overlay (`compose.spaces.yml`, `setup.sh --spaces`, added 2026-12-26)

People ask a gateway for a container, a Compose project or a small virtual machine and a provider runs it
([features/peer-spaces.md](../features/peer-spaces.md)). Requested by Pheonix on 2026-12-26 (section A-2). Two halves:

- **Lending** (roles `both` and `node`, `--spaces N`): settings of the compose broker in `compose.docker-tests.yml`, below.
- **Handing out** (roles `both` and `gateway`, `--spaces N` or `--serve-spaces`): the overlay `compose.spaces.yml` on the own
  gateway. It publishes one more port, on 127.0.0.1 only.

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `GATEWAY_SPACES_AGENTS` | boolean | `false` | `true`, `false` | no | whether models in agent runs may use workspaces | `false` unless you want it |
| `GATEWAY_SPACES` | word | `all` with the overlay, `off` without | `off`, `admin`, `all` | no | which keys may open workspaces | `admin` when only you should use it |
| `GATEWAY_SPACES_PER_KEY` | integer | `2` | 1-64 | no | open workspaces per key | CWE-770 |
| `GATEWAY_SPACES_PREVIEW_PORT` | port | `8095` | 1-65535 | no | port on this computer for previews | bound to 127.0.0.1 |
| `GATEWAY_SPACES_PREVIEW_ORIGIN` | address | `http://localhost:8095` | `scheme://domain[:port]` | no | what previews are called in the browser; every workspace and port gets a name in front of the domain | anything but `localhost` must be https, with a domain that holds nothing else (CWE-319, CWE-346) |
| `P2P_COMPOSE_BROKER_MEMORY`, `P2P_COMPOSE_BROKER_PIDS` | size, integer | `128m`, `64` (`256m`, `128` with `--spaces`) | | no | limits of the broker itself | CWE-400 |
| `P2P_COMPOSE_SPACES` | integer | `0` | 0-32 | no | Workspaces at the same time; 0 offers none ([features/peer-spaces.md](../features/peer-spaces.md)). | Off by default (NIST CM-7). Above 0, other people's programs run here. |
| `P2P_COMPOSE_SPACES_MEMORY_MB` | integer | `4096` | 256-1048576 | no | Memory of all workspaces together. | CWE-400. Keep it below the machine's free memory. |
| `P2P_COMPOSE_SPACES_CPUS` | integer | `4` | 1-256 | no | CPUs of all workspaces together. | CWE-400. |
| `P2P_COMPOSE_SPACES_DISK_MB` | integer | `10240` | 256-10485760 | no | What all workspaces together may write. | CWE-400; measured by a watchdog. |
| `P2P_COMPOSE_SPACES_MAX_TTL_S` | integer | `86400` | 300-2592000 | no | Longest life of a workspace. | CWE-404. |
| `P2P_COMPOSE_SPACES_MAX_IDLE_S` | integer | `3600` | 60-86400 | no | Longest unused time before it is frozen. | CWE-400. |
| `P2P_COMPOSE_SPACES_SNAPSHOTS` | integer | `4` | 0-64 | no | Saved copies kept. | CWE-770. |
| `P2P_COMPOSE_SPACES_SNAPSHOT_DAYS` | integer | `7` | 1-90 | no | Days a saved copy is kept. | CWE-404. |
| `P2P_COMPOSE_SPACES_ISOLATION` | word | `container` | `container`, `gvisor`, `vm` | no | Weakest isolation accepted. The last two need such a runtime in the engine; without it the broker offers no workspace. Register gVisor with `--overlay2=none`, or saved copies are not offered. | `gvisor` or `vm` for a public provider: a container shares the kernel (NIST SC-39). |
| `P2P_COMPOSE_SPACES_VM_IMAGE` | image | empty | a local image built from `deploy/vm/Dockerfile` | no | Offers the kind `vm`. | Never pulled; you build it. |
| `P2P_COMPOSE_SPACES_PACKAGES` | string | empty | a container name | no | The package proxy (`compose.spaces-packages.yml` sets it; `setup.sh --spaces-packages`). | Empty = no way out (NIST SC-7). |
| `P2P_SPACES_EGRESS_NAME` | string | `p2p-ai-spaces-egress` | a container name | no | Name of that proxy's container; change it only when two stacks share one engine. | Only a labelled container is connected. |
| `P2P_SPACES_EGRESS_HOSTS` | list | the registries in [files/spaces-packages-allowlist.md](../files/spaces-packages-allowlist.md) | host names | no | Replaces the list of hosts. | Every added host is a new way out for strangers' programs (CWE-441). |
| `P2P_SPACES_EGRESS_RATE_PER_MIN`, `P2P_SPACES_EGRESS_MAX_MB_PER_DAY`, `P2P_SPACES_EGRESS_MAX_CONNS` | integer | `600`, `2048`, `32` | as `P2P_EGRESS_*` | no | Limits for all workspaces together. | Keeps your line usable (CWE-770). |
| `P2P_COMPOSE_SPACES_DATA` | list | empty | at most 8 `NAME=VOLUME` pairs | no | Engine volumes a workspace may mount read-only, for example a dataset. | Names of volumes, never folders (CWE-668). Everyone who gets a workspace can read them. |
| `P2P_COMPOSE_SPACES_RELAY_IMAGE` | image | the broker's own image | an image with `/p2pcompose` | no | Carries web previews. | The relay has no network of its own beyond the workspace's. |

Fixed in the overlay: `GATEWAY_SPACES_FILE=/data/spaces.json`, `GATEWAY_SPACES_PREVIEW_LISTEN=0.0.0.0:8095` inside the
container. `P2P_COMPOSE_SPACES_ISOLATION=gvisor` or `vm` is the safer value for a provider who lends to strangers.

### Universal sandbox overlay (`compose.universal.yml`, `setup.sh --universal`, added 2026-11-30)

The universal sandbox of ADR-035 (phase U2b; design [features/universal-sandbox-and-flows-design.md](../features/universal-sandbox-and-flows-design.md),
how copies are placed [features/node-workspace-sync.md](../features/node-workspace-sync.md), "The universal sandbox copy").
Off unless `COMPOSE_FILE` lists the overlay **and** `COMPOSE_PROFILES` holds `universal`; `setup.sh --universal`
writes both (roles `both` and `node`; refused with `--role gateway`, exit 1). With a remote gateway setup also adds
`compose.universal-remote.yml`, which gives `p2p-node-universal` the gateway relay, the same way
`compose.windows-remote.yml` does for the Windows node. Compose builds the image `p2p-ai/sandbox:universal-lite-debian12`
from `deploy/Dockerfile.sandbox.universal-lite-debian12` ([features/dev-images.md](../features/dev-images.md), "universal-lite").

Two services:

- `universal`: the sandbox runner in the universal image with `P2P_SANDBOX_COPY_KIND=universal`, so it reports
  `copy_kind: "universal"` and the gateway places only universal copies on it (and universal copies only on runners
  like it).
- `p2p-node-universal`: a second node of this volunteer (name `<P2P_NODE_NAME>-universal`, its own identity key in
  the volume `node_universal_data`), the same image and hardening as `p2p-node`, connected to the runner through the
  volume `universal_sock`. It reaches Ollama from no network, so it lists no models and gets no inference.

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `P2P_UNIVERSAL_IMAGE` | image | `p2p-ai/sandbox:universal-lite-debian12` | an image name, best with `@sha256:` | no | the runner's image | pin by digest in production (CIS Docker 4.2) |
| `P2P_UNIVERSAL_IMAGE_DIGEST` | digest | empty | `sha256:` and 64 hex | no | the digest the runner reports, checked against a signed toolchain manifest when there is one | lets the gateway check the tool claims (CWE-345) |
| `P2P_UNIVERSAL_MEM_GB` | integer | `2` | 1 to the machine's memory | no | the runner's memory (swap equal); also the node's RAM claim | CWE-400 |
| `P2P_UNIVERSAL_CPUS` | number | `2` | above 0 | no | the runner's CPUs; also the node's core claim | CWE-400 |
| `P2P_UNIVERSAL_WORK_MB` | integer | `2048` | 64 and up | no | size of the runner's `/work` tmpfs (memory) for one job's copy and build output | CWE-400; counts against the memory limit |

The runner shares `P2P_SANDBOX_MAX_WALL_S` and `P2P_SANDBOX_MAX_SESSION_S` with `sandbox`, and the node shares
`P2P_NODE_MCP_NODE_PATH`, `P2P_NODE_MCP_READ_ONLY`, the TLS and master settings with `p2p-node`.

Fixed in the overlay (not settings), the same as compose.yml's `sandbox` unless said: `network_mode: none`,
`cap_drop: [ALL]`, `no-new-privileges`, read-only root, `user: "10002:10001"`, `init: false` (the runner is PID 1),
`pids_limit` 512 (256 for `sandbox`: builds start more processes), core dumps off, `/tmp` tmpfs 64 MB `noexec`, the
gateway id and public key. The node: `cap_drop: [ALL]`, `no-new-privileges`, read-only root, 512 MB, 256 processes,
the resolver bound of `p2p-node`, network `gw_internal` only (plus `relay_internal` with a remote gateway). The volume
`universal_sock` is tmpfs, 1 MB, owned by 10002 with group 10001 and mode 0750, mounted with `z` (SELinux).

### Offline security lab overlay (`compose.lab.yml`, `setup.sh --offline-lab`, added 2026-12-09, EXPERIMENTAL)

The offline security lab of ADR-063 (design [features/offline-security-lab-design.md](../features/offline-security-lab-design.md),
feature [features/offline-security-lab.md](../features/offline-security-lab.md)): sandbox-only pentests of your
**own** code in a runner with **no network at all**. Off unless `COMPOSE_FILE` lists the overlay **and**
`COMPOSE_PROFILES` holds `offline-lab`; `setup.sh --offline-lab` writes both and also sets `GATEWAY_OFFLINE_LAB=on`
and turns `GATEWAY_EXEC` on (roles `both` and `node`; own gateway only; refused with `--role gateway` or a
`--node-role` without Ollama, exit 1). Compose builds `p2p-ai/sandbox:lab-debian12` from
`deploy/Dockerfile.sandbox.lab-debian12`.

Two services:

- `lab-sandbox`: the lab runner in the lab image with `P2P_SANDBOX_OFFLINE_LAB=on`, so it runs **only** `lab` jobs
  (one `p2plab` step, no interactive sessions), generates an ephemeral in-process Ed25519 signing key, runs egress
  canaries before and after every job and refuses to start unless the only interface is loopback.
- `p2p-node-lab`: a second node of this volunteer (name `<P2P_NODE_NAME>-lab`, its own identity key in the volume
  `node_lab_data`), the same image and hardening as `p2p-node`, connected to the runner through the volume
  `lab_sandbox_sock`. It also serves the chat-only model broker on `lab_infer_sock` (so a lab engine can use a local
  model with no network of its own) and reaches Ollama (network `backend`) for it; the lab runner never does. In
  profiles `[offline-lab, offline-lab-artex]`, so it serves whichever runner is up.

**ARTEX runner (profile `offline-lab-artex`, ADR-063 §8.3.3).** An alternative runner `lab-sandbox-artex`, built from
`deploy/Dockerfile.sandbox.lab-artex-debian12`, runs the arm's-length ARTEX engine. Enable **either** `offline-lab`
**or** `offline-lab-artex`, never both (they share the job socket). It keeps the same no-network seal and canaries,
but ARTEX must run as root to isolate its own agents, so this runner is **container-root under a user namespace**
(run it under rootless Podman): `cap_drop: ALL` then only `SETUID/SETGID/CHOWN/DAC_OVERRIDE/FOWNER/SETPCAP/KILL`
added, `no-new-privileges` kept on, `network_mode: none`, read-only root with a tmpfs `/work`. It runs as
`user: "0:10001"` — container-root uid (which the runner permits only because it verifies uid 0 is userns-remapped,
via `P2P_SANDBOX_ALLOW_CONTAINER_ROOT=1`) with the node's group `10001`, so the job socket the runner creates is
reachable by the lab node (the same shared-group mechanism the native `lab-sandbox` uses). The driver drops
PostgreSQL to the non-root `postgres` user, writes everything inside its Landlock-confined job workspace, and lets
ARTEX drop its agents (mode A). Mode B (`P2P_LAB_ARTEX_ALLOW_UNISOLATED`) is a developer-only local switch and is
**not** set here. It passes the compose-hardening check
([commands/compose-hardening-check.md](../commands/compose-hardening-check.md)).

Its own variables (besides the shared `P2P_LAB_*` below): `P2P_LAB_ARTEX_IMAGE` (default
`p2p-ai/sandbox:lab-artex-debian12`), `P2P_LAB_ARTEX_IMAGE_DIGEST`, `P2P_LAB_ARTEX_MEM_GB` (default `4`),
`P2P_LAB_ARTEX_CPUS` (default `2`), `P2P_LAB_ARTEX_WORK_MB` (default `6144`), `P2P_LAB_ARTEX_MAX_WALL_S` (default
`1800`). ARTEX needs a model, so set `P2P_LAB_INFER_SOCKET` (the broker). There is **no** compose variable for mode B:
a developer who needs it sets `P2P_LAB_ARTEX_ALLOW_UNISOLATED=1` on the runner by hand on their own machine.

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `P2P_LAB_IMAGE` | image | `p2p-ai/sandbox:lab-debian12` | an image name, best with `@sha256:` | no | the lab runner's image | pin by digest in production (CIS Docker 4.2) |
| `P2P_LAB_DOCKERFILE` | path | `deploy/Dockerfile.sandbox.lab-debian12` | `deploy/Dockerfile.sandbox.lab-debian12` or `deploy/Dockerfile.sandbox.lab-toolbox-debian13` | no | which Dockerfile builds the lab runner image; the toolbox one adds the catalogue's static tools (semgrep, bandit, gosec + Go, gitleaks, flawfinder, shellcheck, checksec). Set `P2P_LAB_IMAGE` to a matching tag (`p2p-ai/sandbox:lab-toolbox-debian13`) (added 2026-12-12) | both images have the same no-network hardening; the toolbox is larger, every tool in it is hash- or snapshot-pinned (docs/files/lab-toolbox-requirements.md) |
| `P2P_LAB_IMAGE_DIGEST` | digest | empty | `sha256:` and 64 hex | no | the digest the runner reports | lets the gateway check the tool claims (CWE-345) |
| `P2P_LAB_ENGINES` | list | `native` | `native`, `artex` (comma list) | no | engines this runner may use; the gateway's own allow-list caps it | ARTEX opt-in, arm's-length |
| `P2P_LAB_ARTEX_MODE` | enum | `dynamic` | `dynamic`, `static` | no | run mode for the `artex` engine (rejected unless `artex` is in `P2P_LAB_ENGINES`); `dynamic` runs ARTEX + your app on loopback, `static` reviews source only | mode is attested, never chosen by a job; both run only inside the no-egress envelope (ADR-063 §8.3.2) |
| `P2P_LAB_ARTEX_NATIVE_TOOLS` | enum | `0` | `0`, `1` | no | carries model tool-calls through the broker/bridge so a tool-calling agent model can drive the `artex` engine; wired to both the runner (`P2P_SANDBOX_LAB_ARTEX_NATIVE_TOOLS`) and the node broker (`P2P_NODE_LAB_INFER_TOOLS`) | off by default (NIST CM-7); rejected on a non-artex image or without a broker socket; the broker never executes a tool, only relays structured output; bounded (CWE-400); the native path drops any tool call naming a tool ARTEX did not offer (CWE-20); attested as `artex_native_tools` (ADR-063 §8.3.4) |
| `P2P_LAB_ARTEX_IDLE_GRACE_S` | integer | `0` (driver default: 120s static / 300s dynamic) | `0`–`86400` | no | how long a static `artex` review may go with **no model-call activity** before the driver exports what was found and stops, instead of running to the wall budget; wired to the runner as `P2P_SANDBOX_LAB_ARTEX_IDLE_GRACE_S` | runner-only operational knob, never a job field, not attested; the grace is measured from bridge model-call activity (resets on each call, never fires mid-call), so raising it only lets a quiet run wait longer; the wall budget bounds the run regardless (CWE-400); rejected on a non-artex image |
| `P2P_LAB_INFER_NUM_CTX` | int | empty | `0` (default) or `2048`–`262144` | no | model context window the broker asks for; empty leaves the model/profile default, except the broker still asks for 32768 on the ARTEX native-tools path (its ~16k-token tool prompt truncates on a small context) | bounded so a typo cannot request an enormous KV cache (CWE-20/CWE-400); a host Ollama behind `ollama-guard` with a forced `GUARD_NUM_CTX`/`P2P_HOST_OLLAMA_NUM_CTX` overrides it downward, so raise that for an ARTEX lab |
| `P2P_LAB_INFER_MODEL` | model tag | first of `P2P_NODE_MODELS` | one model tag, no comma, no `//` | no | the model the broker answers with | a single local model only (CWE-20) |
| `P2P_LAB_INFER_SOCKET` | path | `/run/p2p-lab-infer/infer.sock` | absolute path ≤ 100 bytes | no | the broker socket (runner connects, node serves); empty disables model triage | chat only (CWE-918) |
| `P2P_LAB_CANARY_PORTS` | list | `11434,8080,8000,7400,3000` | comma list of ports 1–65535 | no | host-loopback ports the egress canaries must find closed | fails the job if any is reachable (NIST SI-6) |
| `P2P_LAB_MEM_GB` | integer | `2` | 1 to the machine's memory | no | the runner's memory (swap equal); also the node's RAM claim | CWE-400 |
| `P2P_LAB_CPUS` | number | `2` | above 0 | no | the runner's CPUs; also the node's core claim | CWE-400 |
| `P2P_LAB_WORK_MB` | integer | `2048` | 64 and up | no | size of the runner's `/work` tmpfs for one job's copy and scanner output | CWE-400 |
| `P2P_LAB_MAX_WALL_S` | integer | `1800` | 1 and up | no | the lab's wall-clock cap | CWE-400, CWE-770 |

The matching gateway settings (`GATEWAY_OFFLINE_LAB`, `GATEWAY_OFFLINE_LAB_ENGINES`, `GATEWAY_OFFLINE_LAB_PUBLIC`,
`GATEWAY_OFFLINE_LAB_MAX_WALL_S`, `GATEWAY_OFFLINE_LAB_PER_KEY_DAY`, `GATEWAY_OFFLINE_LAB_APPROVABLE`,
`GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL`) are in the
gateway table below; the overlay never weakens the no-network envelope.

Fixed in the overlay (not settings), the same as compose.yml's `sandbox` unless said: `network_mode: none`,
`cap_drop: [ALL]`, `no-new-privileges`, read-only root, `user: "10002:10001"`, `init: false` (the runner is PID 1),
`pids_limit` 512, core dumps off, `/work` and `/tmp` tmpfs, the gateway id and public key. The node: `cap_drop:
[ALL]`, `no-new-privileges`, read-only root, 512 MB, 256 processes, the resolver bound of `p2p-node`, networks
`backend` and `gw_internal`. `lab_sandbox_sock` is tmpfs, 1 MB, owned by 10002, group 10001, mode 0750; `lab_infer_sock`
is tmpfs, 1 MB, owned by the **node** (10001) because the node serves that socket, group 10001, mode 0750; both with
`z` (SELinux).

### Windows VM overlay (`compose.windows.yml`, `setup.sh --windows`)

The "with Windows" release ([features/volunteer-windows-vm.md](../features/volunteer-windows-vm.md)): an optional
Windows 11 VM in a container (dockur/windows), which needs KVM. Off unless `COMPOSE_FILE` lists the overlay **and**
`COMPOSE_PROFILES` holds `windows`. `setup.sh --windows` checks KVM first, writes the keys below and
`secrets/windows_password`, runs the prepare step once and starts the VM. Added 2026-11-12, requested by Pheonix
(two releases, the Windows one with a KVM check that stops with a clear message), thread "Prebundle dev MCP tools
and context pooling".

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `P2P_WINDOWS_IMAGE` | image | `p2p-ai/windows-vm:dev` | an image name, best with `@sha256:` | no | the VM image (`deploy/Dockerfile.windows-vm`) | pin by digest in production (CIS Docker 4.2) |
| `P2P_WINDOWS_AUTO` | `0` or `1` | `0` | `0`, `1` | yes (written by setup) | `1` when setup ran with `--windows-auto` (the desktop app's default), whether or not the VM was left out this time; read only by the desktop app so Replace keeps the choice (added 2026-11-23) | not read by any container; the app accepts only `1` as on (CWE-20) |
| `P2P_WINDOWS_VERSION` | string | `11` | `11` (Windows 11 Pro), `11e`, `11l` (Enterprise, LTSC evaluation), `2025` (Server 2025 evaluation) | no | what the prepare step downloads (dockur's `VERSION`) | all four come from Microsoft with a known SHA-256; the entry wrapper refuses anything else, including URLs (CWE-20) |
| `P2P_WINDOWS_RAM_GB` | integer | `8` | 4-256 | no | VM memory (`RAM_SIZE`) | the container's memory limit follows it |
| `P2P_WINDOWS_CPUS` | integer | `4` | 1-64 | no | VM cores (`CPU_CORES`) and the container's `cpus` limit | CWE-400 |
| `P2P_WINDOWS_DISK_GB` | integer | `64` | 64-2048 | no | VM disk (`DISK_SIZE`), a growable image in the volume | Docker's disk must hold it plus the media |
| `P2P_WINDOWS_MEM_LIMIT_GB` | integer | RAM + 2 | at least RAM + 1 | no | the container's `mem_limit` and `memswap_limit` (VM plus QEMU) | CIS Docker 5.10 |
| `P2P_WINDOWS_USER` | string | `p2p` | a letter, then up to 19 of `A-Z a-z 0-9 _ -` | optional | the VM's admin account (`USERNAME`) | the wrapper refuses other characters |
| `P2P_WINDOWS_DOWNLOAD_MB` | integer | `20480` | 1-102400 | optional | the Microsoft-only proxy's daily byte budget (`P2P_EGRESS_MAX_MB_PER_DAY`) | bounds the one-time download (CWE-400) |
| `P2P_PROBE_WINDOWS_PASS` | `host:port` | `windows:8006` | `host:port` | no | what `probe-windows` must reach (dockur's progress page in the VM container) | proves the probe sits on a working network |

Fixed in the overlay (not settings), with their security effect:

- **Both VM services:** `devices: [/dev/kvm]` only (no tap device, no disk or USB passthrough); `cap_drop: [ALL]`
  and `cap_add: [SETUID, SETGID]` (passt and dnsmasq change to unprivileged users; tested 2026-11-12); 
  `no-new-privileges`; Docker's default seccomp and AppArmor/SELinux profiles; `read_only: false`
  (SECURITY-WARNING: dockur writes into `/run`, `/var` and `/etc`; the VM, not the container, holds jobs); the
  secret `windows_password`; the volume `windows_storage` at `/storage`; `pids_limit` 512; core dumps off;
  `stop_grace_period` 2m (ACPI shutdown); no published port.
- **dockur settings:** `NETWORK=passt` (user-mode networking: the guest's connections leave through the container's
  own network, and only the listed ports are forwarded in), `DHCP=N`, `SAMBA=N` (no share between the container and
  the VM), `VERIFY=Y` (SHA-256 of the downloaded media), `USER_PORTS` empty (the wrapper refuses any other value
  and sets it itself: none in prepare mode, the Windows runner's 7400 in run mode). The entry wrapper forces
  these again, plus `DEBUG=N`, `LOG=Y` (install.bat's log in `C:\OEM\install.log`), `PROTECT=Y` (HTTP basic
  authentication with the VM's password on dockur's progress page, port 8006) and `DISPLAY=disabled` (no VNC
  server), refuses `ARGUMENTS`, `HOST_PORTS`, `COMMAND` and `PASS` (in run mode it sets `ARGUMENTS` itself to one
  fixed option, the runner's read-only configuration CD), and gives dockur no other setting: a dockur
  variable added to this file or the environment is dropped, not passed on (deny by default, 2026-11-12)
  ([files/windows-vm-oem.md](../files/windows-vm-oem.md)).
- **`windows-prepare`:** `P2P_WINDOWS_MODE=prepare`, `https_proxy=http_proxy=http://windows-egress:3128`, network
  `win_prep` only, `restart: "no"`.
- **`windows`:** `P2P_WINDOWS_MODE=run`, no proxy, network `win_internal` only, `restart: unless-stopped`, healthcheck
  "QEMU runs and is not shutting down". For the Windows runner in the VM (part 2b, 2026-11-12):
  `P2P_WINDOWS_GATEWAY_ID` from `P2P_GATEWAY_ID` (required: Compose stops with "Set P2P_GATEWAY_ID in .env"),
  `P2P_WINDOWS_GATEWAY_PUBKEY_FILE` from `P2P_GATEWAY_PUBKEY_PATH` (default `/keys/gateway_public_key_hex`; the
  wrapper accepts only a plain file, not a link, directly in `/keys` or `/gateway`), the `gateway_pub` volume read-only
  at `/keys` and the public `./gateway` folder read-only at `/gateway` (the gateway's public key, public information,
  the same two places the node reads it from), and `depends_on: gateway` healthy with
  `required: false` (own gateway: its key exists before the wrapper reads it; skipped with a remote gateway). The
  wrapper puts both values on a read-only CD for the VM at every start
  ([files/windows-vm-oem.md](../files/windows-vm-oem.md)).
- **`windows-egress`:** the egress proxy in mode `docs` with `P2P_EGRESS_ALLOW_DEFAULTS=0` and
  `P2P_EGRESS_ALLOW_HOSTS=.microsoft.com` (Microsoft's hosts only; dockur's third-party mirrors are refused),
  `P2P_EGRESS_MAX_CONNS` 16, `P2P_EGRESS_MAX_CONN_S` 14400 (long tunnels for a slow line), `P2P_EGRESS_RATE_PER_MIN`
  120; user 10003, no capabilities, read-only root, 128 MiB; private, loopback, link-local and metadata addresses
  refused as for the web proxy ([commands/p2pegress.md](../commands/p2pegress.md)).

Volume `windows_storage`: the VM's disk and the downloaded media, and `/storage/p2p-prepared`, the marker the entry
wrapper writes after a clean prepare step. Remove it (`docker volume rm p2p-volunteer_windows_storage`, with the
stack stopped) to start over.

#### The Windows node and its bridge (part 3a, 2026-11-12)

Two more services start with the running VM (profile `windows`). They have no settings of their own in `.env`: the
Windows node takes the same gateway settings as `p2p-node` and its hardware claims from the VM's keys above.

```mermaid
flowchart LR
  NW[p2p-node-windows] -- "gw_internal (or relay_internal\nwith a remote gateway)" --> G[gateway]
  NW -- "Unix socket, windows_sock volume\n(read-only mount)" --> B[windows-bridge]
  B -- "win_internal, TCP 7400 only" --> V["windows (VM)\nthe Windows runner"]
```

- **`windows-bridge`:** the egress image (`P2P_EGRESS_IMAGE`) in mode `socket`: `P2P_EGRESS_SOCKET` =
  `/run/p2p-windows/sandbox.sock`, `P2P_EGRESS_SOCKET_TARGET` = `windows:7400`, `P2P_EGRESS_MAX_CONNS` 8,
  `P2P_EGRESS_RATE_PER_MIN` 120, `P2P_EGRESS_IDLE_S` 3900 (longer than the runner's longest job). User `10008:10001`
  (its own UID, the node's group), network `win_internal` only, the volume `windows_sock` at `/run/p2p-windows`; no
  capabilities, `no-new-privileges`, read-only root, 64 MiB, 0.5 CPU, 64 processes, no core dumps, no port.
  Healthcheck `p2pegress --healthcheck` (the socket exists; it does not connect). Every setting:
  [commands/p2pegress.md](../commands/p2pegress.md) (mode `socket`).
- **`p2p-node-windows`:** the node image (`P2P_NODE_IMAGE`) with `P2P_NODE_NAME` = the node's name plus
  `-windows`, the same `P2P_GATEWAY_*` and TLS settings and the same `enroll_token` secret as `p2p-node`,
  `P2P_NODE_CPU_CORES` from `P2P_WINDOWS_CPUS`, `P2P_NODE_RAM_GB` from `P2P_WINDOWS_RAM_GB`, no GPU, and
  `P2P_NODE_SANDBOX_SOCKET` = the bridge's socket. Its own identity key in `node_windows_data` (back it up). Network
  `gw_internal` only (with a remote gateway, `compose.windows-remote.yml` adds `relay_internal` and
  `P2P_NODE_GATEWAY_PROXY=http://gateway-relay:3128`); never `backend`, so it reaches no Ollama and lists no
  models, and never `win_internal`. The same hardening as `p2p-node`. It waits for the bridge to be healthy, not for
  the VM: until the runner answers it reports no sandbox, and it re-checks every 30 s.
- **Volume `windows_sock`:** tmpfs, 1 MB, owner 10008, group 10001, mode 0750; the socket in it is 0660. Only the
  bridge and the node's group can use it; it never touches the disk.
- **Volume `node_windows_data`:** the Windows node's identity key, created owner-only on first start.

With `--dev-tools`, setup sets `GATEWAY_EXEC=admin` also when `--windows` is the only environment (`--linux off`),
so admin keys can start runs on the Windows node (part 3a; before, only a Linux environment turned it on).

### Windows host runner overlay (`compose.windows-host.yml`, added 2026-11-30, EXPERIMENTAL)

Windows jobs run on this Windows computer itself, through OpenAI Codex's sandbox
([features/codex-windows-sandbox.md](../features/codex-windows-sandbox.md), section 4), instead of in a Windows
VM. The runner (`p2psandbox.exe`, `P2P_SANDBOX_BACKEND=codex-elevated`) runs on the host as the normal user and
listens on `127.0.0.1` only; start it before the stack. Since ADR-037 P2 (2026-11-30) `setup.sh --windows-jobs
codex-elevated` adds the files and the keys below, and the desktop app starts the runner ("Windows jobs on this
computer" on the Setup page). By hand it is still `COMPOSE_FILE=compose.yml:compose.windows-host.yml` (and
`compose.remote-gateway.yml:...:compose.windows-host-remote.yml` with a remote gateway), then `docker compose up -d`.

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `P2P_WINDOWS_JOBS` | word | `vm` (written by setup) | `vm`, `codex-elevated` | no | where Windows jobs run (`setup.sh --windows-jobs`); read only by the desktop app (Set up again, the runner panel), not by any container | any other value is ignored by the app (CWE-20); the app starts the runner only for `codex-elevated` |
| `P2P_WINDOWS_HOST_RUNNER_PORT` | integer | `7400` | 1024-65535 | no | the runner's loopback port: the bridge's target (`host.docker.internal:<port>`) and the runner's `P2P_SANDBOX_LISTEN=127.0.0.1:<port>` set by the desktop app | the app refuses a value outside 1024-65535 rather than guessing, so the bridge and the runner never disagree (fail closed) |

```mermaid
flowchart LR
  NH[p2p-node-windows-host] -- "gw_internal (or relay_internal\nwith a remote gateway)" --> G[gateway]
  NH -- "Unix socket, windows_host_sock\n(read-only mount)" --> B[windows-host-bridge]
  B -- "winhost_out, host.docker.internal:7400 only" --> R["p2psandbox.exe on the host\n127.0.0.1:7400"]
```

| Key (`.env`) | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `P2P_WINDOWS_HOST_RUNNER_PORT` | integer | `7400` | 1024-65535 | no | The host runner's loopback port (`P2P_SANDBOX_LISTEN=127.0.0.1:<port>` on the host). The bridge's only target is `host.docker.internal:<port>`; keep the runner on `127.0.0.1` so nothing on the LAN can reach it (NIST SC-7) |

- **`windows-host-bridge`:** the egress image in mode `socket`: `P2P_EGRESS_SOCKET` =
  `/run/p2p-windows-host/sandbox.sock`, `P2P_EGRESS_SOCKET_TARGET` = `host.docker.internal:<port>` (p2pegress
  refuses a public, loopback or link-local answer), `P2P_EGRESS_MAX_CONNS` 8, `P2P_EGRESS_RATE_PER_MIN` 120,
  `P2P_EGRESS_IDLE_S` 3900. User `10008:10001`, network `winhost_out` only (the one network with a route to the
  host), no capabilities, `no-new-privileges`, read-only root, 64 MiB, 0.5 CPU, 64 processes, no core dumps, no port.
- **`p2p-node-windows-host`:** the node image with `P2P_NODE_NAME` = the node's name plus `-winhost`, the same
  gateway, TLS and `enroll_token` settings as `p2p-node`, no GPU, `P2P_NODE_SANDBOX_SOCKET` = the bridge's socket,
  its own identity key in `node_windows_host_data` (back it up), resolver bound `dns_opt` `timeout:1 attempts:2`.
  Network `gw_internal` only, never `winhost_out` and never `backend`. The same hardening as `p2p-node`.
- **Volume `windows_host_sock`:** tmpfs, 1 MB, owner 10008, group 10001, mode 0750; only the bridge and the node's
  group can use the socket (CWE-732).
- **Why no firewall rule:** Docker Desktop forwards `host.docker.internal` to services on the host's loopback
  (checked on Windows 11 with Docker Desktop, 2026-11-30), so the runner never listens on the LAN. Podman on Hyper-V
  does not; on Podman use a native Go node with `sandbox_addr` instead.
- **No secret on the port:** the runner checks the gateway's signature on every job envelope, refuses an
  Everyone-writable work folder and proves at start-up that jobs run as another account without network.

### Gateway sandbox overlay (`compose.gateway-sandbox*.yml`, `setup.sh --gateway-sandbox`, added 2026-12-01, EXPERIMENTAL)

ADR-037 P3: a computer that runs the gateway (with or without a models node) also runs a sandbox for it, so nodes
that only have models can still use toolkits. Either way there is a node with role `tools` that holds the project
copies and a Linux runner with no network, so the gateway keeps one code path for tools (copies, runs, web, compose
tests) and the runner keeps its own UID:

| `--gateway-sandbox` | Files | The tools node |
|---|---|---|
| `local` (P3b, recommended) | `compose.gateway-sandbox.yml` + `compose.gateway-sandbox-local.yml` | built into the gateway process (`GATEWAY_SANDBOX=local`); key and copies in the gateway's data volume (`/data/sandbox-node`); the gateway lists its peer id itself |
| `tools-node` (P3a) | `compose.gateway-sandbox.yml` + `compose.gateway-sandbox-node.yml` | a second container, `p2p-node-gateway-tools`; setup makes its key and writes the id to `GATEWAY_LOCAL_TOOL_PEERS` |

Guide:
[features/desktop-config-gateway-sandbox.md](../features/desktop-config-gateway-sandbox.md) section 2.4.

```mermaid
flowchart LR
  M["p2p-node (models)\nor remote nodes"] -- gw_internal / internet --> G[gateway]
  T["p2p-node-gateway-tools\nP2P_NODE_ROLE=tools"] -- "gw_internal only" --> G
  T -- "Unix socket, gateway_sandbox_sock\n(read-only mount)" --> S["gateway-sandbox\n(p2psandbox, network none)"]
```

| Key (`.env`) | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `P2P_GATEWAY_SANDBOX` | word | absent (`off`) | `local`, `tools-node` | no | written only with `--gateway-sandbox local` or `tools-node`; read by the desktop app (Set up again), not by any container | an unknown value is ignored by the app (CWE-20) |
| `P2P_GATEWAY_TOOLS_VOLUME` | name | made by setup | `p2p-gateway-tools-<8 hex>` | yes with `compose.gateway-sandbox-node.yml` | named volume holding the tools node's identity key (`/data/node-go.key`) and its project copies; kept across `setup.sh --force` because its peer id is listed in `GATEWAY_LOCAL_TOOL_PEERS` | the key is made inside the node image by `p2pnode --keygen` with `--network none --read-only --cap-drop ALL --security-opt no-new-privileges`; only the public peer id leaves it (NIST SC-12, CWE-732). Back the volume up |
| `GATEWAY_LOCAL_TOOL_PEERS` | list | empty | up to 16 peer ids, 40 lowercase hex | yes for `--tool-host gateway` | the gateway's own tools nodes; written by setup from `p2pnode --keygen` | these peers are routed at trust `private` and need no approval (`GATEWAY_NODE_REQUIRE_APPROVAL`): only list nodes on this computer whose key you made (NIST AC-6, IA-3) |
| `GATEWAY_TOOL_HOST` | word | `any` | `any`, `tools-node`, `gateway` | no | which nodes may run tools: `any` = every node with a sandbox (as before); `tools-node` = nodes with role `tools` and the local tool peers; `gateway` = only the local tool peers | a node that may not host tools is treated as having no sandbox, web or compose runner and no workspace; models nodes never host tools. Routing still never goes below a call's trust level (NIST AC-4, AC-6) |
| `P2P_NODE_ROLE` | word | `both` | `both`, `models`, `tools` | no | the main node's role (`setup.sh --node-role`); the tools node in this overlay is always `tools` | the node enforces it itself before any handler (`permission_denied` / `role_denied`), and reports it so the gateway routes accordingly (NIST AC-3) |
| `P2P_NODE_SERVE_PUBLIC_NETWORK` | 0/1 | `0` | `0`, `1` | no | the main node runs requests from the public network (`setup.sh --serve-public-network`, ADR-037 P4) | off by default; the node refuses public-network requests itself (`origin_denied`) unless this is `1` (NIST CM-7) |
| `P2P_NODE_TLS_PIN_ONLY` | 0/1 | `0` | `0`, `1` | no | trust the gateway by `P2P_NODE_TLS_PIN_SHA256` alone (`setup.sh --join auto` with a pinned advert, ADR-037 P4) | needs the pin; the pin comes from the gateway's signed advert (CWE-295, CWE-345) |
| `P2P_NODE_OPEN_JOIN` | 0/1 | `0` | `0`, `1` | no | join an open-enrollment gateway without a token (`setup.sh --join auto`); `secrets/enroll_token` is then empty | the entrypoint refuses a token file that is not empty (CWE-522) |
| `P2P_JOIN` | text | `file` | `file`, `auto` | no | how the node found its gateway (`setup.sh --join`); read back by the desktop app only | none (no container reads it) |
| `P2P_DISCOVERY_DIRECTORIES` | list | empty | 1-8 public https URLs | no | the node's `--directories` (read back by the app), or the gateway's `--advertise-to` (`GATEWAY_DISCOVERY_DIRECTORIES`) | public https only (CWE-918) |
| `P2P_WANT_SANDBOX` | 0/1 | `0` | `0`, `1` | no | `setup.sh --want-sandbox`; read back by the app | none |
| `P2P_OPEN_ENROLLMENT` | 0/1 | `0` | `0`, `1` | no | `setup.sh --open-enrollment`; read back by the app | none (the `GATEWAY_*` keys below do the work) |
| `GATEWAY_NODE_OPEN_ENROLLMENT` | bool | `false` | `true`, `false` | no | nodes may attach without the token (`--open-enrollment`) | always trust `public`, capped, approval still applies ([features/open-enrollment.md](../features/open-enrollment.md)) |
| `GATEWAY_DISCOVERY_ADVERTISE` | text | `off` | `off`, `on` | no | publish the signed advert to `P2P_DISCOVERY_DIRECTORIES` (key `/data/gateway-discovery.key`, made on first start) | off by default (NIST CM-7) |
| `GATEWAY_DISCOVERY_PUBLIC_URL`, `GATEWAY_DISCOVERY_ATTACH_URL` | URL | empty | public https | with advertise on | `https://<public-host>:8090` (the node port answers the probe too; the API stays on 127.0.0.1) | the gateway refuses private addresses here (CWE-918) |
| `GATEWAY_DISCOVERY_ENROLLMENT` | text | `closed` | `closed`, `approval`, `open` | no | what the advert says about joining; `open` must match `GATEWAY_NODE_OPEN_ENROLLMENT` | never a weaker or stronger door than the real one (CWE-451) |
| `GATEWAY_DISCOVERY_TLS_PIN` | text | `off` | `off`, `auto` | no | `auto`: the advert carries the SHA-256 of `/tls/tls.crt` (`tls_pin_sha256`) | lets strangers' nodes check this own-CA certificate (CWE-295); an unreadable certificate stops the advert (fail closed) |
| `GATEWAY_DISCOVERY_OPERATOR` | text | `off` | `off`, `on` | no | NR-18: each advert carries the signed-in operator's 5-minute `operate` token (setup.sh `--operator-issuer`/`--operator-audience`) | lets strict directories count gateways per person; publishing stops (fail closed) until the desktop's "Sign this gateway in" stored a sign-in |
| `GATEWAY_DISCOVERY_OPERATOR_ISSUER` | text | empty | the account service's https issuer | with `on` | where the gateway trades its refresh token | https only, no user info or query (CWE-319, CWE-918) |
| `GATEWAY_DISCOVERY_OPERATOR_CLIENT` | text | `p2p-desktop` | client id | with `on` | the client the operator signed in with | set by compose; change only for a CLI sign-in (`p2pai-cli`) |
| `GATEWAY_DISCOVERY_OPERATOR_AUDIENCE` | text | empty | 3-128 of `a-z 0-9 . _ : -` | with `on` | the directories' token audience | the token is good only there (NIST AC-6) |
| `GATEWAY_DISCOVERY_OPERATOR_REFRESH_FILE` | path | `/data/operator-refresh.token` | fixed by compose | with `on` | the refresh token, in the gateway's own data volume, 0600, written by `PUT /v1/admin/discovery/operator` and on every rotation | a secret: never in `.env`, never logged (CWE-522, CWE-532, CWE-732) |

- **`gateway-sandbox`:** the sandbox image (`P2P_SANDBOX_IMAGE`, `SANDBOX_TOOLKIT`), `network_mode: none`, user
  `10002:10001`, every capability dropped, `no-new-privileges`, read-only root, `/work` and `/tmp` tmpfs (`/tmp`
  `noexec`), `pids_limit` 256, memory and CPU from `P2P_SANDBOX_MEM_GB` / `P2P_SANDBOX_CPUS`, no core dumps. It checks
  the gateway's Ed25519 signature on every job with the key from `gateway_pub` (CWE-345).
- **`gateway` with `compose.gateway-sandbox-local.yml`:** `GATEWAY_SANDBOX=local`, `GATEWAY_SANDBOX_SOCKET=/run/p2p-sandbox/sandbox.sock`
  (the runner's socket folder mounted read-only), `GATEWAY_SANDBOX_DATA_DIR=/data/sandbox-node`,
  `GATEWAY_SANDBOX_NODE_URL=https://gateway:8090` and `GATEWAY_SANDBOX_NODE_CA_FILE=/sandbox-ca/ca.pem` (the local
  CA's certificate, `gateway/ca.pem`, read-only; the CA key is never mounted). The built-in node checks the gateway's
  certificate like any node (CWE-295). Every other gateway setting of `compose.yml` stays; memory rises to 1 GiB for
  the copies, and `/tmp` from 64 to 256 MiB, because the built-in node keeps a job's input files (up to 64 MiB) there
  while the job runs. Settings: [gateway-compose.md](gateway-compose.md) (`GATEWAY_SANDBOX*`).
- **`p2p-node-gateway-tools`:** the Go node image, name `<P2P_NODE_NAME>-gwtools`, gateway `https://gateway:8090` with
  the local CA, the `enroll_token` secret, `P2P_NODE_ROLE=tools` (no Ollama address, no models, never asks Ollama),
  `P2P_NODE_SERVE_MASTER=0`, network `gw_internal` only (no route to the internet, the LAN or Ollama, NIST SC-7), the
  same hardening as `p2p-node`, 512 MiB.
- **Volume `gateway_sandbox_sock`:** tmpfs, 1 MB, owner 10002, group 10001, mode 0750 (CWE-732).
- Refused by setup: with `--gateway-url` (a remote gateway's operator decides), and `--tool-host gateway` without
  `--gateway-sandbox`. With `--dev-tools`, `GATEWAY_EXEC=admin` also when the gateway's sandbox is the only
  environment.

### More gateways for the same node (`compose.upstreams.yml`, `setup.sh --also-join`, added 2026-12-02, EXPERIMENTAL)

ADR-039 M1c. With `--also-join` (role `node`, a remote main gateway), setup writes `gateway/upstreams.json`, one
token file per extra gateway and the CA of each join file that has one, adds `compose.upstreams.yml`, and extends
`P2P_RELAY_TARGETS` to exactly the main gateway and these gateways. The node keeps one connection per gateway, all
through the same `gateway-relay`; every gateway shares the node's one job limit
([features/multi-upstream-nodes.md](../features/multi-upstream-nodes.md)).

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `P2P_NODE_UPSTREAM_MODE` | word | `main-first` | `main-first`, `parallel` | no | how the gateways share the node (`setup.sh --upstream-mode`; the node's `upstream_mode`) | one job limit for all (CWE-770); `main-first` keeps the owner's main gateway first |
| `P2P_NODE_HELP_DEV_ORCHESTRATORS` | word | `off` | `off`, `ask`, `auto` | no | may the node serve Dev-Orchestrators (`setup.sh --help-dev-orchestrators`; the node's `help_dev_orchestrators`, used from M3) | off by default (NIST CM-7) |
| `P2P_NODE_UPSTREAMS_FILE` | path | set by the overlay | `/gateway/upstreams.json` | with the overlay | the node's `upstreams_file`; fixed in `compose.upstreams.yml`, not in `.env` | the file holds no secret; the node parses it strictly (64 KiB, unknown keys refused, every field checked; CWE-20) |

Files (all written by setup; never edit them by hand, run setup again with `--force`):

| File | Mode | Contents |
|---|---|---|
| `gateway/upstreams.json` | 0644, mounted read-only at `/gateway` | a JSON array, one entry per extra gateway: `name` (`up2`..`up8`), `kind` `gateway`, `gateway_url`, `gateway_id`, `gateway_public_key_hex`, `enroll_token_file` (`/run/secrets/upstream_token_N`, absent for an open join), `gateway_proxy` `http://gateway-relay:3128`, `tls` (`pin_sha256`, `pin_only` for a discovered gateway, `ca_file`). Keys: [features/multi-upstream-nodes.md](../features/multi-upstream-nodes.md) |
| `gateway/upstream-upN-ca.pem` | 0644 | the CA certificate from that gateway's join file, decoded and checked to be one PEM certificate (NIST SC-12) |
| `secrets/upstream_token_1`..`7` | 0644 inside the owner-only `secrets/` | that gateway's enrollment token; all seven always exist (Compose needs every declared secret) and an unused one is empty |

Refused by setup: another role than `node`, more than 7, a main gateway behind NAT (`--gateway-relays`), and an extra
gateway that is the main one or listed twice, behind NAT, loopback, link-local or private without `--gateway-on-lan`.

### Saved gateway settings (`gateway-settings.env`, added 2026-11-17)

The gateway service loads an optional `gateway-settings.env` from this folder (`env_file`, `required: false`). The
desktop app's Gateway settings page writes it with settings that passed the gateway's own check; every key in the
gateway's `environment:` block wins over it, and the app refuses to save those keys or any secret. `setup.sh --force`
keeps it. Every rule: [gateway-settings-env.md](gateway-settings-env.md).

### Request tracing overlay (`compose.tracing.yml`, `setup.sh --tracing`, added 2026-11-17)

Opt-in, for the roles `both` and `gateway` (the desktop app's **Request tracing** checkbox, off by default). Service
`traces`: `jaegertracing/jaeger:2.23.0` pinned by digest, the trace viewer and OTLP receiver in one container
([features/request-tracing.md](../features/request-tracing.md)).

| Name | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `TRACES_PORT` | port | `16686` | 1-65535 | no | the viewer's port on 127.0.0.1 | never published on other addresses (CIS Docker 5.13) |
| `GATEWAY_TRACING_SAMPLE` | number | `1` | `0`-`1` | no | share of requests traced | lower it on a busy gateway (the viewer keeps traces in memory) |
| `TRACES_MAX_TRACES` | integer | `20000` | 1 or more | no | added 2026-11-23: most traces the viewer keeps in memory; the oldest are dropped first | bounds memory inside the 512 MB limit (CWE-770); raise it only with more memory |

The overlay sets `GATEWAY_TRACING=otlp` and `GATEWAY_TRACING_ENDPOINT=http://traces:4318` on the gateway (so the
Gateway settings page cannot change them while the overlay is on) and adds both containers to `trace_internal`, an
internal network with no host address. The OTLP port is not published. Jaeger runs as its own non-root user (10001)
with no capabilities, no-new-privileges, a read-only root, a 64 MB noexec `/tmp`, 512 MB memory, 1 CPU and 256
processes. Traces live in memory and are gone when the container restarts. Nodes need no change (they already report
their model timings to the gateway).

Since 2026-11-23 the viewer starts with `--config /etc/jaeger/jaeger.yaml`, the file
`deploy/volunteer/tracing/jaeger.yaml` mounted read-only. It is Jaeger 2.23.0's own all-in-one configuration cut down
to what this stack uses: the OTLP/HTTP receiver on 4318, the in-memory store with `max_traces:
${env:TRACES_MAX_TRACES:-20000}`, and the viewer on 16686 (its unused gRPC query port is bound to the container's
loopback). The Jaeger-protocol and Zipkin receivers, OTLP/gRPC, remote sampling, zPages, expvar, Jaeger's own
Prometheus metrics and the AI/MCP endpoint are left out (fewer listeners, NIST CM-7). Each part of the file is
commented. Change it only together with `scripts/tracing_e2e.py`, which checks the listeners and the bound.

### NEXUS Engine overlay (`compose.nexus.yml`, `setup.sh --nexus`, added 2026-12-01, EXPERIMENTAL)

Opt-in, for the roles `both` and `node` with node role `both` or `models` (the desktop app's **NEXUS Engine in front
of Ollama** checkbox, off by default; ADR-038 E1b). Service `nexus-proxy`: the NEXUS Engine proxy built from the
pinned nexus-engine commit in its P2P-AI profile, between the node and its Ollama
([features/nexus-model-engine.md](../features/nexus-model-engine.md)). The node gets `P2P_NODE_MODEL_ENGINE=auto`,
`P2P_NODE_NEXUS_URL=http://nexus-proxy:11435` and `P2P_NODE_NEXUS_TOKEN_FILE=/run/secrets/nexus_token`.

| Name | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `P2P_NEXUS_REF` | 40 hex | written by setup | a full nexus-engine commit id | yes (with the overlay) | the commit the image is built from (git build context) | never a branch or tag, so the source cannot change under the same setup (SLSA, CWE-494); setup.sh holds the value |
| `P2P_NEXUS_IMAGE` | image tag | `p2p-ai/nexus-proxy:dev` | a local tag | no | the tag the build writes | none |
| `P2P_NEXUS_MAX_TOKENS` | integer | `4096` | 1-131072 | no | the profile's cap on `num_predict`; since 2026-12-04 also given to the node as `P2P_NODE_NEXUS_MAX_TOKENS` (ADR-054 C1) | keep it at least the node's `max_output_tokens`; a larger request goes to Ollama without trying Nexus first |
| `P2P_NEXUS_LOG` | text | `info` | a `RUST_LOG` filter | no | the proxy's log level | `debug` logs more request detail; leave `info` |

Fixed settings: `NEXUS_PROFILE=p2p-ai`, `NEXUS_MOCK_OLLAMA=0`, `NEXUS_OLLAMA_URL=$P2P_NODE_OLLAMA_URL` (the bundled
`ollama`, the `ollama-guard` or the mock), `NEXUS_UPSTREAM_TIMEOUT_SECS=600` (the proxy's default 30 s is too short
for a model on CPU; 600 s is the node's own backend limit) and `NEXUS_ALLOW_REMOTE_OLLAMA=1`. **SECURITY-WARNING:**
the last one is needed because the proxy accepts only loopback upstream names otherwise and reaches Ollama by its
Compose name; here it only allows the one Ollama on the internal network `backend`, whose URL setup.sh picks from a
fixed list (follow-up in nexus-engine: accept private container names without it). The proxy is only on `backend`
(internal, no host address), publishes no port, runs as the image's non-root user 10001 with no capabilities,
no-new-privileges, a read-only root, a 16 MB noexec `/tmp`, its state on the `nexus_data` volume, 512 MB memory, 2
CPUs and 128 processes. Its scale follows `P2P_NODE_SCALE`. The first build compiles Rust and Node.js code and takes
several minutes; Docker builds the git context itself (no git needed on the computer).

### Split model overlay (`compose.split.yml`, `setup.sh --split-model`, added 2026-11-23)

Opt-in, for the roles `both` and `gateway` (the desktop app's **Split a big model across my GPUs** checkbox, off by default; [features/split-sessions.md](../features/split-sessions.md)). It adds no service: the two stages run natively through [`p2psplit run`](../commands/p2psplit.md). The overlay changes the gateway only:

| Setting | Value | Why | Security |
|---|---|---|---|
| `GATEWAY_PLAN_KEY_FILE` | `/data/gateway-plan.key` | the gateway signs a single-use plan per request; it creates the Ed25519 seed 0600 on its data volume at first start | the key never leaves the volume; the helper fetches only the public key |
| `GATEWAY_SHARDED_PIPELINES_FILE` | `/split/pipelines.json` | the split model's head node, digest and layers, written by `p2psplit init` | public data; read once at start, strictly parsed |
| `SSL_CERT_DIR` | `/split/ca` | adds the helper's CA certificate to the trust store the gateway uses to call nodes, so `https://host.docker.internal:11500` verifies; the image's normal CA bundle is still read | the CA is name-constrained (critical) to `host.docker.internal`, `host.containers.internal`, loopback and `p2p-split.local`, and its key was never stored (CWE-295) |
| volume `./split-gateway:/split:ro` | read-only | the two files above | public files only; keys stay in `split/`, never mounted (CWE-732) |
| `extra_hosts` | `host.docker.internal:host-gateway` | the name on a native Linux engine (Docker Desktop has it already) | no port published, no network added (NIST SC-7) |
| `GATEWAY_NODE_PRIVATE_HOSTS` | `host.docker.internal:${P2P_SPLIT_PORT:-11500}` (2026-12-22) | the name leads to this computer, a private address, which the gateway refuses for registered nodes since 2026-12-22 ([features/node-endpoint-guard.md](../features/node-endpoint-guard.md)) | opens this one port of this computer and nothing else (NIST AC-6). `P2P_SPLIT_PORT` is needed only when the helper was set up by hand with another `--listen` port |

`.env` gets `P2P_SPLIT_MODEL_FILE`, `P2P_SPLIT_AT`, `P2P_SPLIT_GPUS` and `P2P_SPLIT_BACKEND`. No container reads them; the desktop app reads them back so Set up again keeps the choice.

### Account sign-in overlay (`compose.accounts.yml`, `setup.sh --accounts-homes`, added 2026-11-22)

Opt-in, for the roles `both` and `gateway` (the desktop app's **Account sign-in** field under Your own gateway,
empty by default). ADR-030 phase A3: people sign in to this gateway with a universal P2P-AI account instead of a key
from its operator ([features/gateway-universal-accounts.md](../features/gateway-universal-accounts.md)).

| Name | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `P2P_ACCOUNTS_HOMES` | list | empty | 1-8 `https://host[:port][/path]\|KEY`, commas (setup.sh checks the form, the gateway checks each key) | with the overlay | the account services to trust, each pinned to its Ed25519 public key | each one can sign anyone in here (CWE-345): pin only services you trust |

The overlay sets `GATEWAY_ACCOUNTS_ACCEPT=on`, `GATEWAY_ACCOUNTS_HOMES` from the line above and
`GATEWAY_ACCOUNTS_KEY_FILE=/run/secrets/accounts_key` on the gateway, so the Gateway settings page cannot change them
while the overlay is on. Nothing new is published and no container is added: people sign in on the account service,
and the gateway only checks the 5-minute tokens (signature by a pinned home, this gateway's id as audience, expiry,
scopes). Each account becomes its own ordinary user key here, with that key's rate limits, caps and audit, and never
admin rights (NIST AC-6). setup.sh refuses the shared default id `volunteer-gw` with this option: a token names one
gateway by id, so a shared id would let a token for another volunteer's gateway work here (CWE-287).

### Website overlay (`compose.website.yml`, `setup.sh --website`, added 2026-11-17)

Opt-in, for the roles `both` and `gateway` (the desktop app's **Website** checkbox, off by default). Service `website`,
image `p2p-ai/web:dev` built from `P2P-AI-Web/TypeScript`.

| Name | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `WEBSITE_ADMIN_EMAIL` | e-mail | none | `email_re` in setup.sh | yes (Compose stops without it) | the first admin account | personal data, kept in `.env` on this machine only |
| `WEBSITE_PORT` | port | `3000` | 1-65535 | no | port on 127.0.0.1 | never published on other addresses (CIS Docker 5.13) |
| `WEBSITE_MFA_REQUIRE_ADMIN` | bool | `false` | `true`, `false` | no | require MFA for admin accounts | `true` recommended once the admin has enrolled (NIST SP 800-63B) |
| `P2P_WEBSITE_IMAGE` | image | `p2p-ai/web:dev` | an image reference | no | use a prebuilt image | pin by digest when set |

How it connects: the website calls `https://gateway:8080` over `site_internal` (internal, no host address; only the
website and the gateway are on it) and checks the gateway's certificate against this setup's CA (`gateway/ca.pem`,
mounted read-only; the CA key is never mounted). TLS is verified, never off (CWE-295). It reads the gateway admin key,
its data key and the admin password from Compose secret files (`*_FILE`, CWE-526) and gives each person their own gateway
key (`GATEWAY_PER_USER_KEYS=auto`), stored encrypted with the data key. The container runs as the image's non-root user
with no capabilities, no-new-privileges, a read-only root, noexec tmpfs mounts, 1 GB memory, 2 CPUs and 512 processes.
Browsers treat `http://localhost` as a secure context, so its Secure cookies work without TLS; serving it to other
computers needs a TLS front end (deploy/gateway's `web-tls`), which this overlay does not include.

### Own gateway

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `GATEWAY_API_BIND`, `GATEWAY_API_PORT` | address, port | `127.0.0.1`, `8080` | an address, 1-65535 | optional | where the API is published | keep loopback unless other machines must call it (CIS Docker 5.13) |
| `GATEWAY_NODE_BIND`, `GATEWAY_NODE_PORT` | address, port | `127.0.0.1`, `8090` | an address, 1-65535 | optional | where the node port is published; `--serve-nodes` sets `0.0.0.0` | other nodes can attach only with approval on |
| `GATEWAY_NODE_REQUIRE_APPROVAL` | bool | `false` (`true` with `--serve-nodes`) | `true`, `false` | no | new nodes wait for approval | always `true` when the node port is not loopback |
| `GATEWAY_NODE_APPROVALS_FILE` | path | empty (`/data/node-approvals.json` with `--serve-nodes`) | a path in `/data` | no | approvals store; only valid with approval on | the gateway refuses it otherwise |
| `GATEWAY_NODE_TRUST`, `GATEWAY_DEFAULT_MIN_TRUST` | string | `trusted` | see [gateway-compose.md](gateway-compose.md) | optional | trust levels | never `public` with strangers |
| `GATEWAY_NODE_ALLOWED_PEERS` | list | empty | 40-hex peer ids | optional | allow-list on top of approval | narrows who can attach |
| `GATEWAY_WORKSPACE_SYNC`, `GATEWAY_WORKSPACE_TOOLS`, `GATEWAY_AGENT_RUNS` | bool | `false` (`true` with `--dev-tools`) | `true`, `false` | no | developer features | off by default (NIST CM-7) |
| `GATEWAY_EXEC` | string | `off` (`admin` with `--dev-tools` and `linux` or `--windows`) | `off`, `admin` | no | who may run code jobs | never `all` on a volunteer machine |
| `GATEWAY_NET_TOOLS` | string | `off` (`admin` with `--dev-tools` and `web`) | `off`, `admin` | no | who may use `web_fetch` | admin keys only |
| `GATEWAY_COMPOSE_TESTS` | bool | `false` (`true` with `--dev-tools`, `--docker-tests` and `linux` or `--windows`) | `true`, `false` | no | offers `compose_up_test` on this node's broker ([features/compose-broker.md](../features/compose-broker.md)) | an exec tool: admin keys only here (`GATEWAY_EXEC=admin`), every call in an agent run waits for the owner |
| `GATEWAY_OFFLINE_LAB` | string | `off` (`on` with `--offline-lab`) | `off`, `on` | no | turns on `POST /v1/labs`, sandbox-only pentests of your own code ([features/offline-security-lab.md](../features/offline-security-lab.md)); needs `GATEWAY_EXEC` on | off by default (NIST CM-7); no URL/host/IP intake field (CWE-918) |
| `GATEWAY_OFFLINE_LAB_ENGINES` | list | `native` | `native`, `artex` (comma list) | no | engine allow-list for labs | ARTEX opt-in, arm's-length |
| `GATEWAY_OFFLINE_LAB_PUBLIC` | bool | `0` | `0`, `1` | no | let public-network peers run labs (still container-only, no egress) | keep `0` unless you serve a public network |
| `GATEWAY_OFFLINE_LAB_MAX_WALL_S` | integer | `1800` | 1 and up | no | per-lab wall-clock cap | CWE-400, CWE-770 |
| `GATEWAY_OFFLINE_LAB_PER_KEY_DAY` | integer | `10` | 1 and up | no | labs per key per day | CWE-770 |
| `GATEWAY_OFFLINE_LAB_APPROVABLE` | list | empty | empty, `all`, or up to 64 lab catalogue tool ids (comma list) | no | which approval-gated lab tools a caller may approve for one lab with `approve_tools` (added 2026-12-12; today only `whatweb` is runnable among them) | empty = no gated tool can ever run (deny by default, NIST AC-6, CM-7); prefer naming tools over `all`; the runner signs the approved list into the attestation (AU-10) |
| `GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL` | list | empty | empty, or up to 16 lab catalogue tool ids (comma list, each once; not `all`) | no | lab tools that normally run without approval but need a per-run approval (`approve_tools`) on this gateway, e.g. `rea` (added 2026-12-12; by default `rea` runs like `checksec`) | only adds approval gates, never removes one (NIST AC-6); the list travels in the signed job, the runner sets `P2P_LAB_REQUIRE_APPROVAL` itself and signs it into the attestation, which the gateway checks (AU-10); a listed tool must also be in `GATEWAY_OFFLINE_LAB_APPROVABLE`, or it never runs |
| `GATEWAY_API_DIALECTS` | list | `anthropic,responses` (not set by `compose.yml`; set it in `gateway-settings.env`) | `anthropic`, `responses`, or `none` | no | extra chat dialects `/v1/messages` and `/v1/responses` ([features/gateway-api-dialects.md](../features/gateway-api-dialects.md)) | same keys and limits as `/v1/chat/completions`; `none` keeps the API surface minimal (NIST CM-7) |
| `GATEWAY_NET_ALLOWED_HOSTS`, `GATEWAY_SHELL_SESSIONS`, `GATEWAY_ORCHESTRATION_TOOLS`, `GATEWAY_RUN_PROBE` (`on`), `GATEWAY_LOG_FORMAT` (`json`), `GATEWAY_ACCESS_LOG` (`true`) | various | as shown | see [gateway-compose.md](gateway-compose.md) | optional | same meaning as for the peer gateway | logging stays on (NIST AU-2) |

Fixed in `compose.yml` (not settable): TLS files `/tls/tls.crt` and `/tls/tls.key`; the three `*_FILE` secrets;
`GATEWAY_P2P_ONLY=true`; `GATEWAY_ALLOW_PRIVATE_NODES=false`; `GATEWAY_MAX_BODY_BYTES=16777216`;
`P2P_NODE_REQUIRE_HTTPS=1`. The gateway's `/tmp` is in memory, 64 MiB, `noexec`, `nosuid`, `nodev` (2026-12-22, CWE-400).
`stop_grace_period: 1m` gives the gateway time to end its last requests and write their records (2026-12-22, CWE-404).
To let a node with a private address register over HTTP, put its `host:port` into `GATEWAY_NODE_PRIVATE_HOSTS` in
`gateway-settings.env` ([features/node-endpoint-guard.md](../features/node-endpoint-guard.md)); the split overlay above
sets that name itself and wins over the file.

### Remote gateway: the gateway relay

Written by setup in remote mode (`--gateway-url`) only. Every setting of the relay itself:
[commands/p2pegress.md](../commands/p2pegress.md) (mode `gateway`).

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `P2P_RELAY_TARGETS` | `host:port` | from `--gateway-url` (port 443 when the URL has none), then each `--also-join` gateway | 1-8 `host:port` entries | yes (remote) | the only address the relay connects to (`P2P_EGRESS_GATEWAY_TARGETS`) | every entry is a way out of the stack; list the gateway only |
| `P2P_RELAY_ALLOW_PRIVATE` | `0`/`1` | `0` (`1` with `--gateway-on-lan`) | `0`, `1` | no | `1` lets the target resolve to a private address (LAN, VPN, this host) | **leave `0`** unless the gateway is on your LAN; loopback, link-local and metadata stay closed even with `1` (CWE-918) |
| `P2P_RELAY_RATE_PER_MIN` | integer | `120` | 1-6000 | optional | new tunnels per minute | CWE-400 |
| `P2P_RELAY_MAX_CONNS` | integer | `16` | 1-256 | optional | tunnels open at once | CWE-770 |
| `P2P_RELAY_IDLE_S` | integer | `300` | 30-3600 | optional | an idle tunnel is closed after this many seconds | CWE-400 |
| `P2P_RELAY_REACH_RELAYS` | URL list | empty (off) | 1-4 https URLs | optional | a gateway behind NAT with no port forwarding (ADR-026): set `P2P_RELAY_TARGETS` to `<gateway id>.reach.p2p-ai.invalid:<port>` and list its relays (from its signed advert) here; passed to `P2P_EGRESS_REACH_RELAYS` | relay hop is verified TLS; the node's TLS and pin run end to end inside it (CWE-295, CWE-319). `setup.sh --gateway-relays` writes it (a join file carries the relays) |
| `P2P_RELAY_REACH_RENDEZVOUS` | URL list | empty (off) | 1-4 https URLs | optional, only for a relay-name target | the gateway's rendezvous services (`setup.sh --gateway-rendezvous`, ADR-026 phase 3b), passed to the gateway relay as `P2P_EGRESS_REACH_RENDEZVOUS`: a fallback for the hole-punch signaling beside `P2P_RELAY_REACH_RELAYS`, or (rendezvous-only gateway, 2026-12-07, relays empty) the only signaling, with `P2P_REACH_STUN_SERVERS` required | TLS verified; the answer is signed by the gateway key, so a rendezvous cannot redirect the node (CWE-345, CWE-918) |
| `P2P_RELAY_REACH_EXTRA` | text | empty (none) | 0-7 entries `GATEWAY_ID|RELAYS|RENDEZVOUS`, `;` between | optional | extra upstreams behind NAT (`setup.sh --also-join`, ADR-039 follow-up, 2026-12-07), passed to the gateway relay as `P2P_EGRESS_REACH_EXTRA`: each relayed upstream's own relays and rendezvous services | each gateway id gets its own dialer, so one hub's relays never carry another (CWE-441); same URL rules as `P2P_RELAY_REACH_RELAYS` (CWE-918) |

Fixed in the overlay: `P2P_EGRESS_MODE=gateway`, the node's `P2P_NODE_GATEWAY_PROXY=http://gateway-relay:3128`,
the relay's user `10006:10006`, no capabilities, read-only root, 64 MiB, no published port. With `--windows`,
`compose.windows-remote.yml` gives `p2p-node-windows` the same proxy setting and `relay_internal`, nothing more.

### Own gateway behind NAT: the relay overlay (`compose.reach-gateway.yml`, `setup.sh --relay`)

Added 2026-11-16 (ADR-026, EXPERIMENTAL). For a gateway with no forwarded port: the `reach-agent` container
(`p2preach serve`, [commands/p2preach.md](../commands/p2preach.md)) holds an outbound TLS tunnel to the relay, and
nodes reach the gateway at `https://<P2P_REACH_NAME>:8090` through it. The gateway certificate lists that name, and
join files carry the name and the relay.

Since 2026-11-17 (phase 2, `p2preach` 0.3.0) the agent and the node's gateway relay also punch a direct QUIC path
through both NATs after the first relayed connection, and new connections use it when it works
([commands/p2preach.md](../commands/p2preach.md#hole-punching-a-direct-path-through-both-nats-phase-2-030)). Nothing
needs to be set: both sides need outbound UDP only, and the relay stays the fallback. To keep a node on the relay,
set `P2P_EGRESS_REACH_PUNCH=0` for its `gateway-relay` service ([commands/p2pegress.md](../commands/p2pegress.md)).

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `P2P_REACH_RELAY` | https URL | empty | `https://host[:port]` (or a pinned volunteer relay URL), not a relay name | with the overlay, unless rendezvous-only | the relay to hold a tunnel to (`--relay`); empty with `P2P_REACH_RENDEZVOUS` set = rendezvous-only (2026-12-07): the agent serves by hole punching only, no relay fallback, and needs `P2P_REACH_STUN_SERVERS`; the agent refuses to start with neither | TLS to the relay is always verified with the image's CA bundle (CWE-295); the relay sees ciphertext only |
| `P2P_REACH_KEY_VOLUME` | volume name | `p2p-reach-key-<8 random hex>` | `p2p-reach-key-[0-9a-f]{8}` | with the overlay | the named volume holding the agent's key; kept across `setup.sh --force` so the relay name stays the same | the key is made by `p2preach keygen` in the reach image (no network, no capabilities), mode 0600, UID 10008, mounted read-only into the agent only (NIST SC-12, CWE-732). Deleting the volume changes the relay name, and every join file must be written again |
| `P2P_REACH_NAME` | relay name | written by setup | `<40 hex>.reach.p2p-ai.invalid` | no container reads it | the gateway's address for nodes; the desktop app reads it for join files when `P2P_PUBLIC_HOST` is empty | public value |
| `P2P_MASTER` | `on`/`off` | `off` (ADR-037: opt in; compose falls back to `off` too) | `on`, `off` | no | sharing with the P2P-AI master gateway (`setup.sh --master`, ADR-032 phase 2); becomes the gateway's `GATEWAY_MASTER`. The compose also sets `GATEWAY_FEDERATION_KEY_FILE=/data/gateway-federation.key` (the member key, created 0600 in the gateway's data volume) | `off` sends nothing to the master (NIST CM-7). `on` is dormant until the master address ships |
| `P2P_MASTER_NODE` | `1`/`0` | `0` (ADR-037: opt in) | `1`, `0` | no | the node's `serve_master` (`P2P_NODE_SERVE_MASTER`, also in `compose.windows.yml`, `compose.universal.yml`, `compose.windows-host.yml`); `setup.sh` writes `1` only with `--master on` | the node's own refusal of master work, independent of the gateway (CWE-636); the entrypoint refuses anything but `1` or `0` |
| `P2P_MASTER_REGISTRY_URL` | URL | empty (the release's built-in address once the master is live) | `https://` plain host; `http://127.0.0.1` or `http://localhost` for a local test | no | read only by the desktop app (ADR-032 phase 5): where it fetches the signed P2P-AI-Stuns list; not passed to any container | an https registry with verified TLS; loopback http is INSECURE, DEV ONLY. Not fetched when `P2P_MASTER=off` |
| `P2P_MASTER_ROOT_KEYS` | base64 list | empty (the release's built-in key) | one or two 32-byte Ed25519 public keys, comma-separated | no | written by `setup.sh --master-root-keys` (2026-12-07); read by the desktop app (the P2P-AI-Stuns list must be signed under these keys); setup also puts them into the `--also-join auto-orch` pick, which then trusts only the master-signed verified-hub list | a public key, not a secret; a wrong or extra key lets that key's holder vouch for lists, so take it only from the project. One malformed key voids the setting (fail closed) |
| `P2P_REACH_STUN_MODE` | word | `public` (written by setup) | `public`, `custom`, `off` | no | where `P2P_REACH_STUN_SERVERS` came from (`setup.sh --stun`, ADR-037); read only by the desktop app (Set up again, Connectivity page), not by any container | public value; any other value is ignored by the app (CWE-20) |
| `P2P_REACH_STUN_SERVERS` | host:port list | the public set with `--stun public` (setup's default); empty in Compose when unset | 0-4 `host:port`, commas | no | STUN servers (`setup.sh --stun` / `--stun-servers`, ADR-032 phase 1, ADR-037): passed to the gateway's `reach-agent` as `--stun` and to the node's `gateway-relay` as `P2P_EGRESS_REACH_STUN`; the desktop NAT check asks them too. Empty = relays only | Their operators see this computer's public address (CWE-359); `setup.sh --stun off` leaves it empty. Values pass setup.sh's allow-list and the agents' own HOST:PORT check (CWE-20) |
| `P2P_REACH_RENDEZVOUS` | URL list | empty | 0-4 `https://host[:port]` URLs, commas | no | rendezvous services the agent also registers at (`--rendezvous`, phase 3b); passed as `--rendezvous`, where an empty value means none | TLS verified with the system roots; registrations are signed by the agent key for each host (CWE-290). Read by the desktop app for join files |
| `P2P_REACH_IMAGE` | image | `p2p-ai/reach:dev` | an image reference | no | the agent's image (a release pins it by digest) | |

Fixed in the overlay: `--forward 8090=gateway:8090` (the only port the relay can reach, CWE-441), user `10008:10008`,
no capabilities, read-only root, 64 MiB, `reach_internal` and `reach_out` only, no published port.

### Volunteer relay offer (`compose.reach-relay.yml`, `setup.sh --offer-relay PORT`, added 2026-12-07, EXPERIMENTAL)

For a volunteer with a public address (or one forwarded port) who wants to carry other gateways that sit behind NAT
([features/volunteer-relay.md](../features/volunteer-relay.md)). The `reach-relay` container runs
`p2preach relay --self-signed /key/relay`: it makes a self-signed certificate for `P2P_RELAY_OFFER_NAME` once, keeps
it in its own volume, and logs `p2preach relay url=https://<name>:<port>/pin/<sha256>`. `setup.sh` prints that URL at
the end, and the desktop app's Connectivity page shows it with the relay's counts ("Relay you offer"). Gateways behind
NAT use it with `setup.sh --gateway-relays` (or `--relay` for their own agent).

| Key | Type | Default | Allowed | Required | Description | Security |
|---|---|---|---|---|---|---|
| `P2P_RELAY_OFFER_PORT` | port | none | 1024-65535, not 8080, 8090, 8443, 8444 or 11434 | with the overlay | the host port published for TCP (tunnels, dials) and UDP (STUN answers), and the port in the pinned URL (`--public-port`) | opt-in; above 1024, so the container needs no capability. Open it in the firewall for TCP and UDP |
| `P2P_RELAY_OFFER_NAME` | host name or IPv4 | `--public-host` | a public DNS name or address (setup refuses localhost, private, CGNAT and link-local addresses) | with the overlay | the relay's `--name`: in its certificate and URL, and part of every signed registration (so a registration cannot be replayed at another relay, CWE-294) | public value |
| `P2P_RELAY_OFFER_VOLUME` | volume name | `p2p-relay-state-<8 random hex>` | `p2p-relay-state-[0-9a-f]{8}` | with the overlay | the named volume with the relay's certificate and key; kept across `setup.sh --force` so the pinned URL stays the same | key made inside the image (CSPRNG, P-256, 0600, `O_EXCL`, UID 10008), mounted only into `reach-relay` (NIST SC-12, CWE-732). Deleting the volume changes the pin; gateways must then be given the new URL |
| `P2P_RELAY_OFFER_MAX_GATEWAYS` | integer | `64` | 1-10000 | no | gateways registered at once (`--max-gateways`); not written by setup | CWE-770 |
| `P2P_RELAY_OFFER_DIALS_PER_MIN` | integer | `120` | 1-6000 | no | dials and punch requests per minute per source /24 or /56 (`--dials-per-min`); not written by setup | NIST SC-5, CWE-400 |

Fixed in the overlay: user `10008:10008`, no capabilities, `no-new-privileges`, read-only root, 128 MiB, 128
processes, 4096 open files, its own `relay_out` bridge (no route to the gateway, node or Ollama containers, NIST SC-7).
The relay accepts only gateways that register with a signature by their own key and joins a dialer only to the
gateway it named, so it is not an open proxy (CWE-441); it sees each gateway's id, timing and byte counts, never the
traffic inside (the node and gateway keep their own TLS end to end).

### Isolation probes

| Key | Type | Default | Allowed | Required | Description |
|---|---|---|---|---|---|
| `P2P_PROBE_MUST_FAIL` | list | this host's router and LAN address on ports 22, 80, 443, 445, if found | `host:port`, comma-separated, at most 64 | no | extra addresses that must stay unreachable |
| `P2P_PROBE_BACKEND_PASS`, `P2P_PROBE_GATEWAY_PASS`, `P2P_PROBE_WEB_PASS` | list | the Ollama, `gateway:8090`, `egress:3128` | `host:port` | no | what each network must still reach |

`probe-relay` (remote overlay) must reach `gateway-relay:3128`, and `probe-windows-prep` (Windows VM overlay)
`windows-egress:3128`; those are fixed in the overlays. `probe-windows` reads `P2P_PROBE_WINDOWS_PASS` (above).

See [isolation-probe](../commands/isolation-probe.md) for the fixed targets.

## Secrets (never in `.env`)

| File | Made by | Used by |
|---|---|---|
| `secrets/enroll_token` | setup (own gateway, 32 CSPRNG bytes) or the remote operator's token file | gateway and node |
| `secrets/admin_key` | setup (own gateway) | gateway; the operator's admin key for the API |
| `secrets/signing_key` | setup (own gateway) | gateway |
| `secrets/website_data_key` | setup with `--website` (32 CSPRNG bytes, URL-safe base64; kept across `--force` so stored keys stay readable) | website: encrypts each person's gateway key at rest |
| `secrets/website_admin_password` | setup with `--website` (CSPRNG; kept across `--force`; never printed) | website: the first admin's password |
| `secrets/accounts_key` | setup with `--accounts-homes` (32 CSPRNG bytes, URL-safe base64; kept across `--force`, or every account would get a new, empty user key) | gateway: turns each account into its own user key (HMAC-SHA-256); never leaves the gateway |
| `secrets/nexus_token` | setup with `--nexus` (32 CSPRNG bytes, URL-safe base64; kept across `--force`) | NEXUS Engine proxy and node: the P2P-AI profile's bearer token |
| `secrets/upstream_token_1`..`7` | setup with `--also-join` (the token from each join file; empty when unused or for an open join; replaced by `--force`) | node: each extra gateway's enrollment token (ADR-039 M1c) |
| `secrets/windows_password` | setup with `--windows` (32 CSPRNG bytes, URL-safe base64) | the Windows VM's entry wrapper: the VM's admin password, set once at install, and the basic-auth password of dockur's page on port 8006 |

Rotate them by running `setup.sh --force`, which stops the stack first. `--force` keeps four kinds of secret, because something
already depends on them: `secrets/nexus_token` (a proxy and a node that were not recreated keep using it), `secrets/windows_password` (the installed VM keeps the password it was installed with),
`secrets/website_*` (the website's stored keys and first admin) and `secrets/accounts_key` (each account's user key
on this gateway). Delete one of these files by hand before `--force` to rotate it.

## Annotated example `.env` (own gateway, placeholders)

```
COMPOSE_FILE=compose.yml:compose.nvidia.yml   # NVIDIA GPU overlay
COMPOSE_PATH_SEPARATOR=:
COMPOSE_PROFILES=gateway,ollama,linux,web     # own gateway, bundled Ollama, sandbox, web tools
P2P_NODE_NAME=volunteer-node
P2P_GATEWAY_ID=volunteer-gw
P2P_CONTAINER_ENGINE=docker
P2P_WINDOWS_AUTO=1
P2P_PUBLIC_HOST=
P2P_GATEWAY_NODE_URL=https://gateway:8090     # TLS to the stack's own gateway
P2P_GATEWAY_PUBKEY_PATH=/keys/gateway_public_key_hex
P2P_NODE_TLS_CA_FILE=/gateway/ca.pem
P2P_NODE_OLLAMA_URL=http://ollama:11434
P2P_NODE_MODELS=llama3.2:1b
P2P_NODE_GPUS=nvidia:RTX 4090:24
SANDBOX_TOOLKIT=
P2P_NODE_SANDBOX_SOCKET=/run/p2p-sandbox/sandbox.sock
P2P_NODE_WEB_SOCKET=/run/p2p-web/web.sock
P2P_EGRESS_MODE=docs                          # documentation sites only
GATEWAY_EXEC=off                              # admin only with --dev-tools
GATEWAY_NODE_BIND=127.0.0.1                   # only this stack's node attaches
GATEWAY_NODE_REQUIRE_APPROVAL=false
GATEWAY_NODE_APPROVALS_FILE=
P2P_PROBE_MUST_FAIL=192.0.2.1:22,192.0.2.1:80 # this host's router (documentation address here)
P2P_PROBE_BACKEND_PASS=ollama:11434
P2P_PROBE_GATEWAY_PASS=gateway:8090
P2P_PROBE_WEB_PASS=egress:3128
```

(Compose `.env` files do not support trailing comments; they are shown here for reading only.)

Remote gateway (`--gateway-url https://gw.example.org:8090`), the lines that differ:

```
COMPOSE_FILE=compose.yml:compose.remote-gateway.yml
COMPOSE_PROFILES=ollama,linux                 # no gateway profile
P2P_GATEWAY_NODE_URL=https://gw.example.org:8090
P2P_GATEWAY_PUBKEY_PATH=/gateway/gateway_public_key_hex
P2P_RELAY_TARGETS=gw.example.org:8090         # the relay's only target
P2P_RELAY_ALLOW_PRIVATE=0                     # 1 only with --gateway-on-lan
```

Docker tests overlay, the lines that differ or are added:

```
COMPOSE_FILE=compose.yml:compose.nvidia.yml:compose.docker-tests.yml
COMPOSE_PROFILES=gateway,ollama,linux,web,docker-tests
P2P_DOCKER_SOCKET_GID=998                     # from p2pcompose --socket-gid (example value; 0 on Docker Desktop)
P2P_COMPOSE_BROKER_IMAGE=p2p-ai/compose-broker:dev
GATEWAY_COMPOSE_TESTS=true                    # own gateway with --dev-tools only
P2P_COMPOSE_REGISTRIES=quay.io,registry.access.redhat.com   # optional: fewer registries
P2P_COMPOSE_MEMORY_BUDGET_MB=2048             # optional: smaller tests
```
