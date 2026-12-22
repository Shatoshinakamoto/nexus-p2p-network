# Peer node: `deploy/peer-node/compose.yml`

What a **compute supplier** runs: one P2P node and its own Ollama, attached to a gateway that runs on another machine. No gateway, web app or database runs here.

## Overview

A peer node offers its machine's CPU or GPU to a P2P-AI network. It needs three long-running containers:

* `ollama`: runs the models on this machine.
* `p2p-node`: connects out to the gateway, receives signed jobs, runs them on the local Ollama and streams the answers back.
* `gateway-relay` (since 2026-11-12): the node's one way out. The node joins internal networks only (`backend`, `relay_internal`); the relay ([p2pegress](../commands/p2pegress.md) in mode `gateway`) is the only container on the outbound bridge `gateway_egress` and opens a tunnel to the gateway's `host:port` (`P2P_RELAY_TARGETS`) and nothing else. Before, the node itself joined `gateway_egress`, so the node container, which handles model output and job results, could reach this machine's LAN, its router and the host (the layout comparison found it, [features/volunteer-all-in-one.md](../features/volunteer-all-in-one.md)). TLS runs end to end through the relay: it sees only encrypted bytes and never the token. Only the Go node can use the relay; the other languages get `compose.direct-gateway.yml` (see Limitations).

Optionally several more (multi-OS): one node + runner pair per operating system, sharing this one Ollama, from the override files `compose.os.<os>.yml` (`setup.sh --sandbox dev-core-debian12,dev-core-ubi9,...`, [commands/peer-node-setup.md](../commands/peer-node-setup.md#several-operating-systems-in-one-call-multi-os)).

Optionally a third container, `sandbox` (profile `sandbox`, any node language), runs code jobs that the gateway signed (`POST /v1/runs` on a gateway with `GATEWAY_EXEC` on; [features/sandbox-runner.md](../features/sandbox-runner.md)). It is off by default: without it the node refuses every job that is not inference.

Optionally two more, `egress` and `web` (profile `web`, Go node only, since 2026-11-12), let the gateway's `web_fetch` tool read public pages through this machine's internet connection ([features/web-fetch.md](../features/web-fetch.md)). The web runner fetches one page for a command the gateway signed and hands the node the text on a Unix socket; it sits on the internal network `web_internal`, whose only way out is the egress proxy, and the proxy connects only to public addresses, so this machine's LAN, its router and the host itself stay out of reach. Neither container mounts a folder of this machine, and neither publishes a port. Off by default: `setup.sh --web docs|open`.

```mermaid
flowchart LR
  G["Gateway, remote"] -- signed web_fetch over https --> N["p2p-node"]
  N -- Unix socket, read-only mount --> W["web runner, web_internal only"]
  W -- CONNECT host:443 --> E["egress proxy, web_internal + web_out"]
  E -- public addresses only, ports 80 and 443 --> I((internet))
  E -. "refused: 10/8, 172.16/12, 192.168/16, 100.64/10, loopback, link-local, metadata" .-> L["this machine and its LAN"]
```

```mermaid
flowchart LR
  N[p2p-node: backend + relay_internal] -- CONNECT gateway host:port --> R[gateway-relay: relay_internal + gateway_egress]
  R -- TLS end to end, that one target only --> G((remote gateway :8090))
  R -. refused: every other host and port; private addresses unless P2P_RELAY_ALLOW_PRIVATE=1; loopback, link-local, metadata always .-> L[this machine and its LAN]
  N -- backend, internal --> O[ollama]
```

The node always calls the gateway; the gateway never calls the node. So the node's machine needs **no open port and no port forwarding**, and the gateway never sees this machine's Ollama.

## How it works

```mermaid
sequenceDiagram
  participant N as p2p-node (this machine)
  participant G as Gateway (remote, https :8090)
  participant O as Ollama (this machine)
  N->>G: hello + enrollment token
  G-->>N: challenge
  N->>G: auth: signed with the node's own key
  N->>G: capabilities: hardware and models
  loop every heartbeat (5 s)
    N->>G: heartbeat
    G-->>N: signed jobs (Ed25519, 60 s lifetime, one-time nonce)
    N->>N: check signature against the gateway public key
    N->>O: /api/chat
    N->>G: events and result
  end
```

1. The gateway operator gives you three things: the gateway's **node address** (`https://<host>:8090`), the gateway's **public key** file (`gateway_public_key_hex`, not secret), and an **enrollment token** (secret).
2. On first start the node creates its own identity key in the `node_data` volume. Its peer id is derived from that key; the gateway shows the node as `<P2P_NODE_NAME>-<first 6 hex of the peer id>`.
3. A job is run only if its signature verifies against the gateway public key, it names this gateway's id, it has not expired and its nonce was not seen before.

## How it is secure

| Threat | Control | Reference |
|---|---|---|
| Someone attaches a fake node | The gateway requires the enrollment token on `hello`; optional `GATEWAY_NODE_ALLOWED_PEERS` and `GATEWAY_NODE_REQUIRE_APPROVAL` on the gateway | NIST IA-3, AC-3, CWE-306 |
| A node over-states its hardware | It reports measured values (or the operator's), never more than the gateway operator approved when approval is on | CWE-345 |
| Hardware settings inject into the node config | `P2P_NODE_CPU_CORES`, `P2P_NODE_RAM_GB`, `P2P_NODE_GPUS` are allow-list checked before they are written | CWE-20, CWE-74 |
| Someone sends the node fake jobs | Every job is Ed25519-signed by the gateway; the node checks signature, gateway id, expiry and nonce | CWE-345, CWE-294 |
| Token or prompts read on the network | The node refuses a non-`https://` gateway URL (`P2P_NODE_REQUIRE_HTTPS=1`); certificates are verified, optionally pinned | CWE-319, CWE-295 |
| Token leaked through the environment | The token is a Compose secret file, not an environment value | CWE-526 |
| Ollama reached from outside | Ollama has no host port and sits on an internal network only the node joins | NIST SC-7 |
| The node container reaches this machine's LAN, router or host | The Go node joins only internal networks (`backend`, `relay_internal`). The gateway relay is the only container on `gateway_egress`; it accepts `CONNECT` to the exact `P2P_RELAY_TARGETS` only, resolves the name itself, checks every address right before it connects and refuses private ranges (unless `P2P_RELAY_ALLOW_PRIVATE=1` for a gateway on the LAN), loopback, link-local and cloud metadata. `setup.sh` refuses a loopback or link-local gateway URL, and a private one without `--gateway-on-lan`, before it writes anything | NIST SC-7, AC-4; CWE-918, CWE-441 |
| A container reaches a service of this host through an internal bridge | `backend`, `relay_internal` and `web_internal` are `internal: true` with no host address on their bridge (`com.docker.network.bridge.inhibit_ipv4`), like every internal network of the all-in-one stack | NIST SC-7 |
| The relay itself is misused | No `ports:`, its own UID 10006, read-only root, `cap_drop: ALL`, `no-new-privileges`, `mem_limit: 64m`, `pids_limit: 64`, `cpus: 0.5`; limits on new tunnels per minute, open tunnels and idle time (`P2P_RELAY_*`) | CIS Docker 5.3, 5.10, 5.12, 5.13, 5.25, 5.28; CWE-770 |
| A start without a build fetches a relay image by name from a registry | With `--image` / `--no-build` and no signed `P2P_EGRESS_IMAGE` from a release archive, `setup.sh` checks that `p2p-ai/egress:dev` is on this host before it writes anything | CWE-494, SLSA |
| Model or tool downloaded by a job | The node never pulls models (`allow_pull` false) and serves only `P2P_NODE_MODELS`; jobs are typed inference only | NIST CM-7 |
| Container breakout impact | Non-root, all capabilities dropped, no privilege escalation, read-only root filesystem | CIS Docker 5.3, 5.12, 5.25 |
| A code job reaches this machine's network or files (sandbox on) | The `sandbox` container has no network at all (`network_mode: none`, and the runner refuses to start with any interface but loopback), runs as UID 10002 (not the node's 10001), mounts only the gateway's public key and its socket, has a read-only root, `cap_drop: ALL`, `no-new-privileges`, `pids_limit`, memory and CPU limits, and runs only jobs whose gateway signature it verified itself | NIST SC-7, CM-7, CWE-668, CWE-345; CIS Docker 5.10-5.12, 5.28 |
| The sandbox is turned on without the operator meaning to | It needs both `COMPOSE_PROFILES=sandbox` and `P2P_NODE_SANDBOX_SOCKET` in `.env` (`setup.sh --sandbox`); the gateway also sends jobs only when its own `GATEWAY_EXEC` is on and, with approval, only to approved nodes | NIST CM-7, AC-3 |
| A page request reaches this machine's LAN, router or the host (web on) | The web runner is only on `web_internal` (`internal: true`, no default route; the runner refuses to start with one). The egress proxy is the only container on `web_out`, resolves every name itself and connects only to public unicast addresses on ports 80 and 443, so a public name that points at `192.168.1.1` or at the Docker bridge is refused (`private_address`) | NIST SC-7, CWE-918 |
| A requester gets a file of this machine through the web runner (web on) | Neither `web` nor `egress` mounts a folder of the host; the runner gets only the gateway's public key (read-only) and its socket volume (tmpfs). It runs only commands whose gateway signature it verified itself | CWE-552, CWE-345, OWASP LLM02 |
| Others use this machine's connection (web on) | No `ports:` on either service, the proxy is not on `backend` or `gateway_egress`, and the node is on neither web network: only the runner can reach the proxy. The volunteer's own limits apply to everything: `P2P_EGRESS_RATE_PER_MIN`, `P2P_EGRESS_MAX_MB_PER_DAY` | NIST SC-5, SC-7, CWE-770 |
| The web runner is turned on without the operator meaning to | It needs both `web` in `COMPOSE_PROFILES` and `P2P_NODE_WEB_SOCKET` (`setup.sh --web`); the gateway offers `web_fetch` only when its own `GATEWAY_NET_TOOLS` is on, and asks the run's owner before the first request to each new host in agent runs | NIST CM-7, AC-3 |

Following these controls does not make a deployment compliant with any standard by itself; that needs an assessment.

Resource limits (CIS Docker 5.10, 5.28; NIST SC-5): `ollama` and `model-init` have
`mem_limit: ${P2P_OLLAMA_MEM_GB:-8}g` and `pids_limit: 1024`; `p2p-node` has `mem_limit: 512m`
and `pids_limit: 256`. There is no CPU limit by default, because Docker refuses a `cpus` value above
the host's CPU count; add one in an override file and set `P2P_NODE_CPU_CORES` to match. Every
container keeps Docker's default seccomp profile (no `seccomp=unconfined`, CIS Docker 5.21). Check it
with `python3 -I scripts/compose-hardening-check.py --placeholders -f deploy/peer-node/compose.yml
--profile init --profile sandbox --profile web` ([commands/compose-hardening-check.md](../commands/compose-hardening-check.md)).
`egress` has `mem_limit: 128m`, `pids_limit: 64`, `cpus: 1`; `web` has `mem_limit: 256m`, `pids_limit: 64`,
`cpus: 1`; `gateway-relay` has `mem_limit: 64m`, `pids_limit: 64`, `cpus: 0.5`.

## How to use it

### One command (recommended)

```bash
deploy/peer-node/setup.sh --gateway-url https://gw.example.org:8090 --gateway-id p2p-gateway \
    --pubkey <64 hex from the operator> --token-file ~/Downloads/enroll_token
```

On Windows: `.\deploy\peer-node\setup.ps1 -GatewayUrl ... -GatewayId ... -PubKey ... -TokenFile ...`. The script checks Docker, validates every value, checks the key against the live gateway over verified https, writes the files below with the right permissions, downloads the model and starts both containers. Every option: [commands/peer-node-setup.md](../commands/peer-node-setup.md).

### By hand

```bash
cd deploy/peer-node
cp .env.example .env            # edit NODE_LANG, P2P_NODE_NAME, P2P_GATEWAY_NODE_URL, P2P_GATEWAY_ID, P2P_NODE_MODELS
mkdir -p gateway secrets
chmod 700 secrets               # SECURITY: only you can open this folder
cp /path/from/operator/gateway_public_key_hex gateway/
printf '%s\n' '<token from the gateway operator>' > secrets/enroll_token
chmod 644 secrets/enroll_token  # the node container (UID 10001) must read it; the 0700 folder keeps others out
docker compose --profile init run --rm model-init     # download the models once
docker compose up -d --build
docker compose logs -f p2p-node                       # "starting go node my-peer-node", then heartbeats
```

The gateway operator can read the public key over TLS from the gateway's node port: `GET https://<host>:8090/v1/node/identity` returns `gateway_id` and `gateway_public_key_hex`. Compare it with the file you were given before trusting it.

Stop with `docker compose down`. `docker compose down -v` also deletes the models and the node's identity key (the node then gets a new peer id, and an allow-list on the gateway must be updated).

## Files

| Path | Secret | What it is |
|---|---|---|
| `deploy/peer-node/.env` | no | Settings below. Ignored by git. |
| `deploy/peer-node/gateway/gateway_public_key_hex` | no | The gateway's public node key, 64 hex. Mounted read-only at `/gateway`. |
| `deploy/peer-node/gateway/ca.pem` | no | Optional CA bundle when the gateway certificate comes from a private CA. |
| `deploy/peer-node/secrets/enroll_token` | **yes** | The enrollment token, 16-512 printable characters. Ignored by git. Keep the `secrets/` folder `chmod 700` (Windows: an ACL for your user only, which `setup.ps1` sets). The file itself must be readable by the node container's user, UID 10001, because Compose bind-mounts it: a `chmod 600` file owned by you is unreadable there on Linux, and the node exits with `P2P_NODE_ENROLL_TOKEN_FILE is unreadable`. |
| `deploy/peer-node/compose.host-ollama.yml` | no | Optional override: use the Ollama on the host through `ollama-guard` (`setup.sh --host-ollama`); switches the bundled Ollama off. Settings: `P2P_HOST_OLLAMA_URL`, `P2P_HOST_OLLAMA_ALLOW_CLOUD`, `P2P_HOST_OLLAMA_HOST_ONLY` (default `1`: the guard accepts only `host.docker.internal`, never a LAN address; `0` to name this PC's own LAN address on purpose). |
| `deploy/peer-node/compose.host-ollama.os.debian12.yml`, `compose.host-ollama.os.ubi9.yml`, `compose.host-ollama.os.ubuntu2604.yml` | no | Optional overrides, added by `setup.sh --host-ollama` / `setup.ps1 -HostOllama` for each extra OS pair: `p2p-node-<os>` waits for `ollama-guard` (not the bundled Ollama, which `compose.host-ollama.yml` turns off) and uses `P2P_NODE_OLLAMA_URL=http://ollama-guard:11434`. Load them after `compose.host-ollama.yml` and `compose.os.<os>.yml`. No new setting; the security of `compose.host-ollama.yml` applies (the node stays on the internal network and reaches only the guard). Added 2026-11-12. |
| `deploy/peer-node/compose.amd.yml` | no | Optional override: ROCm Ollama with `/dev/kfd` and `/dev/dri` (`setup.sh --amd`, Linux only; needs `P2P_RENDER_GID`, optional `P2P_VIDEO_GID`). Quit any Ollama running outside Docker first. |
| `deploy/peer-node/compose.gpu.yml` | no | Optional override that gives Ollama the NVIDIA GPU (`setup.sh --nvidia`, or `COMPOSE_FILE=compose.yml:compose.gpu.yml`). |
| `deploy/peer-node/compose.os.debian12.yml`, `compose.os.ubi9.yml`, `compose.os.ubuntu2604.yml` | no | Optional overrides: one more node (`p2p-node-<os>`, own identity volume `node_data_<os>`, own name `P2P_NODE_NAME_<OS>`) and its own no-network runner (`sandbox-<os>`, own socket volume) on that OS, copying every setting of `p2p-node` and `sandbox` (Compose `extends`). `setup.sh` lists the ones it needs in `COMPOSE_FILE`; each exists for the case where that OS is *not* the primary pair. Need `COMPOSE_PROFILES=sandbox`. |
| `deploy/peer-node/compose.direct-gateway.yml` | no | Override for `NODE_LANG` other than `go` (since 2026-11-12): clears `P2P_NODE_GATEWAY_PROXY` (the other nodes have no relay setting and their entrypoint refuses it) and adds `gateway_egress` to `p2p-node`, the layout before the relay. **Accepted risk**: that node container can reach this machine's LAN. `setup.sh` / `setup.ps1` add it with a warning for `--lang` other than `go`. The relay still runs, unused. |
| `deploy/peer-node/compose.direct-gateway.os.debian12.yml`, `compose.direct-gateway.os.ubi9.yml`, `compose.direct-gateway.os.ubuntu2604.yml` | no | The same change for the extra node of `compose.os.<os>.yml`, which copies `compose.yml`'s `p2p-node` through `extends` and so does not see `compose.direct-gateway.yml`. Added after it by the setup scripts. |
| `deploy/peer-node/compose.tls-test.yml` | no | **Test only**: swaps Ollama for the mock, used by `scripts/peer-node-tls-test.sh`. Never use it for a real node. |

## Configuration keys (`.env`)

| Key | Type | Default | Allowed values | Required | Description and security impact |
|---|---|---|---|---|---|
| `NODE_LANG` | string | `go` | `go`, `rust`, `cpp`, `typescript`, `python` | no | Node implementation (`deploy/Dockerfile.node.<lang>`). All five behave the same on the wire. Every language, Rust included (since 2026-11-08), takes `P2P_NODE_TLS_CA_FILE` and the pin. |
| `P2P_NODE_NAME` | string | none | `[A-Za-z0-9._-]{1,64}` | yes | Display name for the gateway operator. |
| `P2P_GATEWAY_NODE_URL` | URL | none | `https://host[:port]` | yes | The gateway's node port. `http://` is refused. |
| `P2P_GATEWAY_ID` | string | none | `[A-Za-z0-9._-]{1,64}` | yes | The gateway's `GATEWAY_ID`. Jobs for any other id are rejected. |
| `P2P_RELAY_TARGETS` | `host:port` | none | the host and port of `P2P_GATEWAY_NODE_URL` (443 when the URL names none); up to 8, comma-separated | yes | The gateway relay's only target(s) (since 2026-11-12). `setup.sh` writes it from `--gateway-url`. Security: every other host and port is refused (`403`), so the relay is no general way out. |
| `P2P_RELAY_ALLOW_PRIVATE` | `0`/`1` | `0` | `0`, `1` | no | `1` lets the relay connect to a private address (10/8, 172.16/12, 192.168/16, 100.64/10) for its targets: a gateway on your LAN, a VPN or this machine (`host.docker.internal` on Docker Desktop). `setup.sh --gateway-on-lan` / `setup.ps1 -GatewayOnLan` write `1`. Loopback, link-local and cloud metadata stay refused even then. Keep `0` for a gateway on the internet. |
| `P2P_RELAY_RATE_PER_MIN`, `P2P_RELAY_MAX_CONNS`, `P2P_RELAY_IDLE_S` | integers | `120`, `16`, `300` | see [commands/p2pegress.md](../commands/p2pegress.md) (mode gateway) | no | New tunnels per minute, open tunnels at once, seconds a silent tunnel stays open (CWE-770). The node holds one long-lived connection, so the defaults are generous. |
| `P2P_NODE_MODELS` | list | none | comma-separated Ollama tags | yes | Models this node serves and `model-init` downloads. |
| `P2P_NODE_TLS_CA_FILE` | path | empty | `/gateway/<file>` | no | CA bundle for a private-CA gateway certificate. Without it the system trust store is used. |
| `P2P_NODE_TLS_PIN_SHA256` | hex list | empty | 64 lowercase hex, or up to four separated by commas (no spaces) | no | SHA-256 of the gateway's leaf certificate (DER). Checked in addition to the chain, never instead. List the next certificate's pin after the current one so a rotation needs no node change ([backup pins](../features/node-gateway-tls.md#backup-pins-and-certificate-rotation)). |
| `P2P_NODE_MAX_CPU_UTIL_PCT` | number | `95` | 1-100 | no | The node refuses new jobs above this host CPU use. |
| `P2P_NODE_MAX_RAM_UTIL_PCT` | number | `95` | 1-100 | no | The node refuses new model loads and jobs above this host RAM use. 100 turns the check off; keep 95 or lower so a gateway can't push the host into swap. |
| `P2P_NODE_HEARTBEAT_S` | integer | `5` | 1-300 | no | How often the node polls the gateway. Lower is faster to pick up jobs and more traffic. |
| `P2P_NODE_CPU_CORES` | integer | detected | 1-4096 | no | CPU cores reported to the gateway. Set it when the `ollama` container is limited: the node only sees its own container. |
| `P2P_NODE_RAM_GB` | number | `P2P_OLLAMA_MEM_GB` (8) | above 0, up to 2 decimals | no | RAM in GiB reported to the gateway. The node container has its own 512 MiB limit, so by default it reports the Ollama container's limit instead. |
| `P2P_OLLAMA_MEM_GB` | whole GiB | `8` | 1 or more | no | Memory limit of `ollama` and `model-init` (`mem_limit` = `memswap_limit`, no swap). It must hold the model plus its context. |
| `P2P_NODE_GPUS` | list | empty (the node probes, and usually finds nothing in a container) | `none`, or `vendor:model:vram_gb[,...]`, vendor `nvidia`, `amd`, `intel`, `apple` or `other` | no | The GPUs Ollama has, for example `nvidia:RTX 4090:24`. Needed when you give Ollama the GPU (the `deploy` block), because the node container cannot see it. The gateway tiers nodes by VRAM, so an honest value matters; a gateway with approval on believes at most what its operator approved. |
| `P2P_NODE_PLATFORM` | string | `auto` | `auto`, `off`, or an absolute path to a JSON file mounted into the container | no | The capability record v1 sent to the gateway (OS, architecture, toolchains). `auto` probes the image ([commands/probe-platform.md](../commands/probe-platform.md)); a path sends your own record ([features/peer-capabilities.md](../features/peer-capabilities.md)). Security: a routing hint only; the gateway allow-lists every field, labels it `self_reported`, and grants nothing because of it. |
| `P2P_NODE_MCP_NODE_PATH` | path | empty (off) | `/usr/local/bin/node` in the Go node image, or empty | no | Go node only: starts the workspace tool host, so the gateway's project members can read (and editors change) the project copies the gateway sent to this node ([features/node-workspace-tools.md](../features/node-workspace-tools.md#in-a-container)). Security: the tools stay inside the node's workspace folder under the Node.js permission model and run only on commands signed by your gateway; leave it empty if you do not want project files worked on here. |
| `P2P_NODE_MCP_READ_ONLY` | `0`/`1` | empty (`0`) | `0`, `1` | no | `1` offers only the read tools. Needs `P2P_NODE_MCP_NODE_PATH`. |
| `P2P_NODE_SELF_TRAINING` | `0`/`1` | `0` | `0`, `1` | no | `1` lets this node answer your gateway's short evaluation questions while it is idle ([features/network-self-training.md](../features/network-self-training.md) section 2.3f). Nothing is trained or downloaded. |
| `P2P_NODE_SELF_TRAINING_IDLE_AFTER_S`, `_MAX_MINUTES_PER_DAY`, `_WINDOWS`, `_NEVER_ON_BATTERY`, `_ALLOW_GPU_WITH_LOADED_MODELS` | see [commands/node-entrypoint.md](../commands/node-entrypoint.md) | empty (node defaults) | as there | no | Caps of idle work; each needs `P2P_NODE_SELF_TRAINING=1` (exit 2 otherwise). With the GPU in the Ollama container the node is never idle while a model is loaded unless `P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS=1`. |
| `P2P_NODE_IMAGE` | image | `p2p-ai/node:<NODE_LANG>` | image reference | no | Use a published image instead of building; pin it by digest. |
| `P2P_WARMUP_TIMEOUT_S` | seconds | `600` | 1 and up | no | Time limit, per model, of the warm-up calls at the end of `model-init` (and `ollama-pull` in the dev stack). Every pulled model is warmed in the listed order, because a node only advertises loaded models; if they do not all fit in memory Ollama unloads the oldest, so list the model you need most last. The warm-up is optional: when one times out the job still succeeds, the model is downloaded and loads on first use. |
| `COMPOSE_FILE`, `COMPOSE_PATH_SEPARATOR` | Compose | `compose.yml` | file names in this folder, `:`-separated | no | Read by Compose itself. `setup.sh` writes `compose.yml`, plus `compose.gpu.yml` with `--nvidia`, and `compose.direct-gateway.yml` (and `compose.direct-gateway.os.<os>.yml`) for a node language other than `go`. Every file listed changes what runs, so list only files you reviewed. |
| `COMPOSE_PROFILES` | Compose | empty | `sandbox`, `web`, `sandbox,web` | no | Read by Compose itself. `sandbox` adds the sandbox runner container, `web` the web runner and its egress proxy. Leave it empty unless you want this machine to run code jobs or fetch pages. `setup.sh` writes one line for both. |
| `P2P_NODE_NAME_DEBIAN12`, `P2P_NODE_NAME_UBI9`, `P2P_NODE_NAME_UBUNTU2604` | string | `<P2P_NODE_NAME>-<os>` | `[A-Za-z0-9._-]{1,64}` | no | Name of the extra node of that OS (multi-OS only). Each is a separate node for the gateway operator. |
| `P2P_SANDBOX_IMAGE_DEBIAN12`, `P2P_SANDBOX_IMAGE_UBI9`, `P2P_SANDBOX_IMAGE_UBUNTU2604` | image | `p2p-ai/sandbox:dev-core-<os>` | image reference | no | Prebuilt runner image of an extra pair instead of building it; pin it by digest. `setup.sh` writes it from a release archive's `RELEASE-IMAGES.env`. |
| `P2P_SANDBOX_IMAGE_DIGEST_DEBIAN12`, `P2P_SANDBOX_IMAGE_DIGEST_UBI9`, `P2P_SANDBOX_IMAGE_DIGEST_UBUNTU2604` | string | empty | `sha256:` and 64 lower-case hex | no | The extra pair's own `P2P_SANDBOX_IMAGE_DIGEST` (since 2026-11-12). Each `sandbox-<os>` service sets it, so it never inherits the primary runner's digest through `extends`; a wrong digest only lowers the manifest label. |
| `P2P_NODE_SANDBOX_SOCKET` | path | empty | `/run/p2p-sandbox/sandbox.sock` | no | Where the node finds the runner (any node language). Empty: the node refuses every `run_job` (`permission_denied`). Set it only together with `COMPOSE_PROFILES=sandbox`. |
| `SANDBOX_TOOLKIT` | string | empty (base runner) | empty, `dev-core-debian12`, `dev-core-ubi9`, `dev-core-ubuntu2604` | no | Which runner image to build ([features/dev-images.md](../features/dev-images.md)): the base runner has `sh`, coreutils and Python; `dev-core-*` add git, gcc/g++/make, Python with pytest and Node.js. More tools do not widen what a job may do. |
| `P2P_SANDBOX_IMAGE` | image | `p2p-ai/sandbox:<SANDBOX_TOOLKIT or dev>` | image reference | no | Use a published runner image instead of building; pin it by digest. |
| `P2P_SANDBOX_IMAGE_DIGEST` | string | empty | `sha256:` and 64 lower-case hex | no | The registry digest of `P2P_SANDBOX_IMAGE` when it is a release image pulled by digest. The runner reports it as `image.digest`; a gateway that holds the release's signed toolchain manifest checks the runner's claims against it ([features/toolchain-manifests.md](../features/toolchain-manifests.md)). A wrong digest only lowers the label; it grants nothing. |
| `P2P_SANDBOX_MEM_GB` | whole GiB | `1` | 1 or more | no | Memory limit of the `sandbox` container (no swap). Jobs that need more are killed by the kernel. |
| `P2P_SANDBOX_CPUS` | number | `1` | above 0, at most this host's CPU count | no | CPU limit of the `sandbox` container. A value above the host's CPU count stops the container from starting. |
| `P2P_SANDBOX_MAX_WALL_S` | integer | `600` | 1-3600 | no | Longest job the runner accepts, in seconds. The gateway never sends a longer one here. |
| `P2P_SANDBOX_MAX_SESSION_S` | integer | `1800` | 0-3600 | no | Longest process session ([../features/sandbox-sessions.md](../features/sandbox-sessions.md)). A session holds the runner while it is open (no job runs beside it), so a lower value frees the runner sooner. `0` turns sessions off. |
| `P2P_NODE_WEB_SOCKET` | path | empty | `/run/p2p-web/web.sock` | no | Go node only (the other node images refuse it at start). Where the node finds the web runner. Empty: the node answers every `web_fetch` with `net_tools_disabled` and reports no `net` record. Set it only together with `web` in `COMPOSE_PROFILES`. |
| `P2P_EGRESS_MODE` | string | `docs` | `docs`, `open` | no | `docs`: only the documentation and package sites of the built-in list ([files/egress-docs-allowlist.md](../files/egress-docs-allowlist.md)) plus `P2P_EGRESS_ALLOW_HOSTS`, the safer choice. `open`: every public host except `P2P_EGRESS_BLOCK_HOSTS`. Private and LAN addresses are refused in both. Security: `open` lets a model read any public page through your connection; on a machine with a public address of its own, see Limitations. |
| `P2P_EGRESS_ALLOW_HOSTS` | host list | empty | comma-separated names; `.name` covers its subdomains | no | Mode `docs`: hosts added to the built-in list. Every entry widens what a model may read; avoid sites with user content. |
| `P2P_EGRESS_BLOCK_HOSTS` | host list | empty | as above | no | Refused in both modes; wins over the allow-list. A typo stops the proxy at start, never a silently missing block. |
| `P2P_EGRESS_RATE_PER_MIN` | integer | `60` | see [commands/p2pegress.md](../commands/p2pegress.md) | no | Your limit: connections per minute through the proxy (CWE-400). |
| `P2P_EGRESS_MAX_MB_PER_DAY` | integer | `500` | see [commands/p2pegress.md](../commands/p2pegress.md) | no | Your limit: megabytes per day through the proxy. |
| `P2P_WEB_RUNNER_IMAGE`, `P2P_EGRESS_IMAGE` | image | `p2p-ai/web-runner:dev`, `p2p-ai/egress:dev` | image reference | no | Prebuilt images instead of building them here; pin them by digest. `P2P_EGRESS_IMAGE` is also the gateway relay's image: release archives list it (since 2026-11-12) and `setup.sh` copies the digest-pinned value to `.env`; without it, `--image` or `--no-build` needs `p2p-ai/egress:dev` on this host (checked before anything is written). Release archives do not list the web runner yet, so `setup.sh --web` with `--image` or `--no-build` checks that image too. |

Fixed for the `sandbox` container (not settable from `.env`, see [deploy-compose.md](deploy-compose.md) for what each does): `network_mode: none`, `user: 10002:10001`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, `init: false` (the runner is PID 1), `pids_limit: 256`, core dumps off, tmpfs `/work` (512 MiB, `exec,nosuid,nodev`) and `/tmp` (16 MiB, `noexec`), `restart: unless-stopped` (exit 3, a replaced socket, restarts it clean), `P2P_SANDBOX_GATEWAY_ID=$P2P_GATEWAY_ID` and the gateway key from `./gateway`.

Fixed for `egress` and `web` (not settable from `.env`): networks (`web_internal` for both, `web_out` for `egress` only), no `ports:`, `user: 10003:10003` (proxy) and `10005:10001` (runner, the node's group so the node can connect to the socket), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, core dumps off, `P2P_WEB_GATEWAY_ID=$P2P_GATEWAY_ID`, the gateway key from `./gateway`, `P2P_WEB_PROXY=egress:3128` and the socket volume `web_sock` (tmpfs, 1 MiB, owner 10005, group 10001, mode 0750; read-only in `p2p-node`). The runner's own settings: [commands/p2pweb.md](../commands/p2pweb.md); the proxy's: [commands/p2pegress.md](../commands/p2pegress.md).

Fixed for `gateway-relay` (not settable from `.env`): `P2P_EGRESS_MODE=gateway`, networks `relay_internal` and `gateway_egress`, no `ports:`, `user: 10006:10006`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, core dumps off, the healthcheck `/p2pegress --healthcheck`. `p2p-node` waits for it to be healthy.

Fixed in the Compose file (not settable): `P2P_NODE_REQUIRE_HTTPS=1`, `P2P_NODE_ENROLL_TOKEN_FILE=/run/secrets/enroll_token`, `P2P_NODE_GATEWAY_PUBKEY_FILE=/gateway/gateway_public_key_hex`, `P2P_NODE_OLLAMA_URL=http://ollama:11434`, `P2P_NODE_GATEWAY_PROXY=http://gateway-relay:3128` (empty with `compose.direct-gateway.yml`). The entrypoint and every value check are described in [commands/node-entrypoint.md](../commands/node-entrypoint.md).

## What the gateway operator must set

On the gateway (see [docker-compose.md](docker-compose.md) and [P2P-AI-Gateways/SPEC.md](../../P2P-AI-Gateways/SPEC.md)):

* For code jobs on nodes with a sandbox: `GATEWAY_EXEC=admin` or `all` (off by default), see [features/sandbox-runner.md](../features/sandbox-runner.md).
* For `web_fetch` on nodes with the web runner: `GATEWAY_NET_TOOLS=admin` or `all` (off by default) with `GATEWAY_WORKSPACE_SYNC=true` and `GATEWAY_WORKSPACE_TOOLS=true`; `deploy/gateway/compose.yml` passes all three through ([gateway-compose.md](gateway-compose.md), [features/web-fetch.md](../features/web-fetch.md)).
* `GATEWAY_NODE_LISTEN=0.0.0.0:8090`, `GATEWAY_NODE_KEY_FILE`, `GATEWAY_NODE_PUBKEY_FILE`, `GATEWAY_ENROLL_TOKEN`, `GATEWAY_ID`.
* `GATEWAY_TLS_CERT` and `GATEWAY_TLS_KEY` (they cover the node port), and no `GATEWAY_ALLOW_INSECURE_HTTP`. The gateway refuses a non-loopback node listener without TLS unless that insecure flag is set.
* Publish port 8090 to the network the nodes come from (firewall it to those networks where possible). The root dev Compose file does not publish it.
* Optional: `GATEWAY_NODE_ALLOWED_PEERS` with each node's peer id.
* Recommended when the nodes belong to other people: `GATEWAY_NODE_REQUIRE_APPROVAL=true` and `GATEWAY_NODE_APPROVALS_FILE`. Your node then shows as "awaiting approval" until the operator approves its peer id with hardware limits ([features/node-approval.md](../features/node-approval.md)). Send the operator your peer id and hardware by another channel.

## Dependencies

| Component | Version | Purpose | CVE check |
|---|---|---|---|
| `ollama/ollama` | 0.40.13, pinned by digest | Model runtime | Scanned by trivy in CI when CI runs; not re-checked live on 2026-11-07 |
| Node images | built from this repository | See [build-matrix.md](../build-matrix.md) | Same |
| Web runner and egress proxy images (profile `web`) | built from `deploy/Dockerfile.web` and `deploy/Dockerfile.egress` (`golang:1.27.4-alpine` pinned by digest, `scratch` final images) | Fetch pages, keep them off the LAN | `govulncheck` clean on Go 1.27.4 (2026-11-11, [features/web-fetch.md](../features/web-fetch.md) section 5) |
| Gateway relay image (always) | the same `deploy/Dockerfile.egress` image, `p2pegress` in mode `gateway`; standard library only | The node's one way out | Same as above; no new dependency (2026-11-12) |

## Limitations and known risks

* **GPU needs declaring.** The node reports its CPU cores and RAM (cgroup limit, else detected) but cannot see a GPU that belongs to the `ollama` container. Set `P2P_NODE_GPUS`, or the gateway schedules the node as CPU-only. Until 2026-11-08 every node reported a fixed 2 cores, 4 GB and no GPU.
* Hardware is a claim. A gateway with `GATEWAY_NODE_REQUIRE_APPROVAL=true` caps it at what its operator approved; without approval it believes the node. Hardware attestation is still on the roadmap.
* Multi-OS: each extra pair is a separate node, so the gateway operator approves it separately and sees it separately; the OSes do not share an identity. The extra runners add attack surface and memory (each node 512 MiB, each runner `P2P_SANDBOX_MEM_GB`). The Compose wiring passed the TLS test with stand-in images (2026-11-10); the real dev-core images have not run three at a time yet.
* An attached node is held by one gateway replica. Several gateway replicas behind one address are not supported for nodes yet.
* The sandbox profile here uses the same container settings as `deploy/compose.yml`, which the cloud and PC Docker tests run; this file's own sandbox profile passed `scripts/peer-node-tls-test.sh --sandbox` on one host (2026-11-08: a TLS gateway in another Compose project, smoke 38/38 with approval on), not yet across two machines. Sandbox jobs need the Go node.
* The web profile (2026-11-12) passed `scripts/peer-node-tls-test.sh --web` on one Linux host in the cloud container, in both proxy modes (HistoryTest runs `2026-11-12_012444Z_peer-node_b82545b`, `2026-11-12_012807Z_peer-node_b82545b`); Docker Desktop on Windows (`setup.ps1 -Web`) is not run yet. With several OSes only the first node gets the web runner. In mode `open`, a service of this machine that listens on the machine's own **public** address is reachable through the proxy like any public host: keep mode `docs` on such a machine, or list that name in `P2P_EGRESS_BLOCK_HOSTS`.
* **Only the Go node uses the gateway relay.** The Rust, C++, TypeScript and Python nodes have no relay setting, so `setup.sh` gives them `compose.direct-gateway.yml` and warns: their node container is on `gateway_egress` as before and can open connections to this machine's LAN, router and host (accepted risk, [SECURITY-LOG.md](../SECURITY-LOG.md) 2026-11-12). The node still talks only to its https gateway, verifies the certificate and every signed job, and runs non-root with no capabilities. Use the Go node (the default) for the isolated layout.
* The relay resolves the gateway's name itself and checks the address it gets: a gateway **name** that resolves to a private address needs `--gateway-on-lan` too, which `setup.sh` cannot see in advance (it checks only address literals). The node log then shows the tunnel refused; `docker compose logs gateway-relay` names the reason.
* The relay runs on every peer node (64 MiB). With `compose.direct-gateway.yml` it runs unused.
* **A crashed `ollama` container costs the node the lookup of its name** before its backend breaker opens and its jobs fail over: on Docker Desktop a lookup of a stopped container's name takes 4 to 8 s to fail ([measured 2026-11-15](../../HistoryTest/runs/2026-11-15_200609Z_node-typescript_202df90/RUN.md)). Every layout bounds the resolver (`dns_opt`): the Go node behind the gateway relay resolves only `ollama` and `gateway-relay`, so it uses the tighter `["timeout:1", "attempts:2"]` (about 2 s, as in the integration stack [deploy-compose.md](deploy-compose.md), `node`), and the direct-gateway layouts — where the node also resolves the public gateway name and a 1 s timeout could fail a slow public resolver — use the looser `["timeout:2", "attempts:1"]`, so a dead `ollama` lookup fails in about 2 s instead of 4 to 8 s. Before 2026-12-16 the direct-gateway layouts reset the resolver (`dns_opt: !reset []`), which is why those nodes (Rust, C++, TypeScript, Python) still waited 4 to 8 s; PRC-F-05 changed all four files. `scripts/test_node_dns_opt.py` checks every layout and fails if a layout loses its bound.
* Not yet run against a gateway on another machine over a real network. The same files pass the one-host TLS test, where the node reaches a TLS gateway only through a published port ([commands/peer-node-tls-test.md](../commands/peer-node-tls-test.md), 2026-11-08); the two-machine run is planned in [testing/two-host-tls-test-plan.md](../testing/two-host-tls-test-plan.md).

## Troubleshooting

* **`P2P_NODE_GATEWAY_URL must be https://`**: use the https address of the gateway's node port.
* **`P2P_NODE_ENROLL_TOKEN_FILE is unreadable`** or **`secret enroll_token: file not found`**: create `secrets/enroll_token`. If it exists, it is probably `chmod 600`: make it 0644 and the folder 0700 (see Files).
* **Gateway log `hello refused (bad enrollment token)`**: the token differs from the gateway's; ask the operator.
* **TLS errors in the node log**: wrong CA or pin, or the gateway certificate does not name the host in `P2P_GATEWAY_NODE_URL`. Never work around it by switching to `http://`.
* **`model not loaded on node`**: run `docker compose --profile init run --rm model-init`.
* **Node attached but gets no jobs; gateway log `awaiting operator approval`**: the gateway requires approval. Give its operator your peer id.
* **`the sandbox runner is not running`** (setup) or the `sandbox` container keeps restarting: `docker compose logs sandbox`. "network interface present" means something gave it a network: the Compose file must keep `network_mode: none`. A `cpus` error means `P2P_SANDBOX_CPUS` is above this host's CPU count.
* **Gateway answers `503 no sandbox peer is available`** with the sandbox on: the gateway needs `GATEWAY_EXEC`, and with approval on it must have approved this node; check that `P2P_NODE_SANDBOX_SOCKET` is set and `NODE_LANG=go`.
* **`web (web runner) is not running`** (setup): `docker compose logs web`. "this container has a default route" means it was attached to a network that is not `internal: true`; keep it on `web_internal` only. "P2P_WEB_GATEWAY_PUBKEY_FILE is missing or unreadable": `gateway/gateway_public_key_hex` is missing.
* **`--web without a build needs the images ...`**: build them first, `docker compose --profile web build web egress`, or run setup without `--image` / `--no-build`.
* **`P2P_NODE_WEB_SOCKET is supported by the Go node only`**: set `NODE_LANG=go` (`setup.sh --lang go`).
* **Every page comes back `refused` / `host_not_listed`**: mode `docs` and the host is not on the list; add it to `P2P_EGRESS_ALLOW_HOSTS` or choose mode `open`. More in [features/web-fetch.md](../features/web-fetch.md#7-troubleshooting).
* **`--gateway-url has a private address; add --gateway-on-lan`**: the gateway is on your LAN, a VPN or this machine; add `--gateway-on-lan` (`-GatewayOnLan`). **`a loopback or link-local gateway cannot be reached`**: `127.0.0.1` inside a container is the container itself; use the machine's LAN address or `host.docker.internal` with `--gateway-on-lan`.
* **Node log `proxy ... 403` or `gateway relay refused`, gateway never sees the node**: the relay refused the tunnel. `docker compose logs gateway-relay` says why: a target that is not `P2P_RELAY_TARGETS` (rerun setup with the right `--gateway-url`), or `private_address` (the gateway name resolves to a private address: `--gateway-on-lan`).
* **`the gateway relay is not running`** (setup): `docker compose logs gateway-relay`; a bad `P2P_RELAY_TARGETS` stops it at start (fail closed).
* **`without a build the gateway relay needs the image p2p-ai/egress:dev`**: build it, `docker compose build gateway-relay`, or run setup without `--image` / `--no-build`, or use a release archive (it lists the signed relay image).
* **`P2P_NODE_GATEWAY_PROXY is supported by the Go node only`**: a node language other than `go` without `compose.direct-gateway.yml` in `COMPOSE_FILE`; rerun `setup.sh --lang <language>` (it adds the file) or add it by hand.
* **`P2P_NODE_GPUS is invalid`**: use `vendor:model:vram_gb` with one of the five vendors, for example `nvidia:RTX 4090:24`; separate several with commas, no spaces around them.
