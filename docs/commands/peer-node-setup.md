# `deploy/peer-node/setup.sh` and `setup.ps1`: one-command peer-node setup

## Purpose

A compute supplier gets three things from a gateway operator: the gateway's **node address** (`https://host:8090`), the gateway's **public key** (64 hex characters, not secret) and an **enrollment token** (secret). These scripts turn them into a running peer node in one command: `p2p-node` and `ollama` from [`deploy/peer-node/compose.yml`](../configuration/peer-node-compose.md), attached to that remote gateway.

What a run does, in order:

1. Refuses to replace an existing `.env` (unless `--force`).
2. Checks that Docker and the Compose v2 plugin work.
3. Validates every value with the same allow-lists as the node image entrypoint ([node-entrypoint.md](node-entrypoint.md)).
4. Reads the token from a file, standard input or a hidden prompt.
5. Fetches `GET /v1/node/identity` from the gateway over verified https and checks that the gateway id and public key match what the operator gave. With `--pin` it also checks that the certificate's SHA-256 is one of the pins.
6. Writes `.env` (no secret), `gateway/gateway_public_key_hex`, `gateway/ca.pem` (optional) and `secrets/enroll_token`.
7. Downloads the models once (`model-init`), starts the containers (`ollama`, `p2p-node` and, since 2026-11-12, the gateway relay `gateway-relay`, plus the sandbox runner with `--sandbox`, and the web runner and its egress proxy with `--web`), and waits for `p2p-node` and the relay to run.

Since 2026-11-12 the node reaches its gateway only through the gateway relay (the node is on internal networks only, [peer-node-compose.md](../configuration/peer-node-compose.md)). Step 3 therefore also derives the relay's one target from `--gateway-url` (`host:port`, port 443 when the URL names none) and refuses a gateway address the relay could never reach: loopback or link-local always, a private address (your LAN, a VPN, this machine) unless `--gateway-on-lan` is given.

`setup.sh` is for Linux and macOS (bash). `setup.ps1` is the Windows version for Docker Desktop (Windows PowerShell 5.1 or PowerShell 7). Both take the same options and behave the same way.

## Synopsis

```bash
deploy/peer-node/setup.sh --gateway-url https://gw.example.org:8090 --gateway-id p2p-gateway \
    --pubkey <64 hex> --token-file ~/Downloads/enroll_token [--name NAME] [--models LIST] [options]
```

```powershell
.\deploy\peer-node\setup.ps1 -GatewayUrl https://gw.example.org:8090 -GatewayId p2p-gateway `
    -PubKey <64 hex> -TokenFile $HOME\Downloads\enroll_token [-Name NAME] [-Models LIST] [options]
```

Run it from a checked-out copy of the repository. There is deliberately no `curl | bash` installer (CLAUDE.md section 3): you can read the script before you run it.

## Privileges

Runs as an ordinary user who may use Docker (the `docker` group, rootless Docker, or Docker Desktop). It never uses `sudo` or Administrator rights and never changes system settings.

## Options

| `setup.sh` | `setup.ps1` | Argument | Default | Allowed values | What it does |
|---|---|---|---|---|---|
| `--gateway-url` | `-GatewayUrl` | URL | asked | `https://host[:port]` | The gateway's node address. `http://` is refused (exit 2). |
| `--gateway-id` | `-GatewayId` | text | asked | `[A-Za-z0-9._-]{1,64}` | The gateway's `GATEWAY_ID`. Must match what the gateway reports. |
| `--gateway-on-lan` | `-GatewayOnLan` | flag | off | | Since 2026-11-12. The gateway has a private address (10/8, 172.16/12, 192.168/16, 100.64/10: your LAN, a VPN, this machine, or `host.docker.internal` on Docker Desktop). Writes `P2P_RELAY_ALLOW_PRIVATE=1`, so the relay may connect to that one target there. Without it a private address literal is refused (exit 2). Loopback (`127.*`, `localhost`), `0.*` and link-local (`169.254.*`) are refused even with it. |
| `--pubkey` | `-PubKey` | hex | asked | 64 hex (any case, spaces ignored) | The gateway's public node key. |
| `--pubkey-file` | `-PubKeyFile` | path | none | readable file | Reads the key from a file instead. |
| `--token-file` | `-TokenFile` | path | none | readable file | File holding the enrollment token (16-512 printable characters, no spaces). |
| `--token-stdin` | `-TokenStdin` | flag | off | | Reads the token from standard input, for example from a secrets manager: `vault kv get -field=token ... \| setup.sh --token-stdin ...`. |
| `--token` | `-Token` | | | | **Refused** (exit 1). A token on the command line shows up in process lists and shell history (CWE-214). |
| `--name` | `-Name` | text | host name | `[A-Za-z0-9._-]{1,64}` | Node name the operator sees (`<name>-<6 hex of the peer id>`). |
| `--models` | `-Models` | list | `llama3.2:1b` | comma-separated Ollama tags | Models this node serves; `model-init` downloads them. |
| `--lang` | `-Lang` | name | `go` | `go`; `rust`, `cpp`, `typescript`, `python` only with `P2P_ALLOW_DEPRECATED_NODE=1` | Node implementation (`deploy/Dockerfile.node.<lang>`). **Since 2026-11-23 (ADR-034) only `go` is offered:** the other four are deprecated and refused with exit 2 unless the environment variable `P2P_ALLOW_DEPRECATED_NODE=1` is set (our own tests do); with it, setup prints a deprecation warning. Only the Go node can use the gateway relay; another language adds `compose.direct-gateway.yml` (and `compose.direct-gateway.os.<os>.yml` with several OSes) to `COMPOSE_FILE` and prints a warning: that node container connects to the gateway directly and can reach this machine's LAN (accepted risk). |
| `--image` | `-Image` | image | build locally | `name[:tag][@sha256:<64 hex>]` | Use a published node image instead of building. Warns when it is not pinned by digest. Nothing is built then, so the relay image must come from a release archive (`P2P_EGRESS_IMAGE`) or be on this host as `p2p-ai/egress:dev` (exit 1 otherwise, before anything is written). |
| `--ca-file` | `-CaFile` | path | system trust store | PEM bundle | CA for a gateway certificate from a private CA. Copied to `gateway/ca.pem`. |
| `--pin` | `-Pin` | hex list | none | 64 hex (colons allowed), or up to four separated by commas | SHA-256 of the gateway's leaf certificate (DER). Checked in addition to the chain, never instead. Later entries are backups, so the next certificate can be pinned before the gateway switches ([backup pins](../features/node-gateway-tls.md#backup-pins-and-certificate-rotation)). |
| `--gpus` | `-Gpus` | list | detected (usually none in a container) | `none` or `vendor:model:vram_gb[,...]` | GPUs reported to the gateway, for example `nvidia:RTX 4090:24`. |
| `--nvidia` | `-Nvidia` | flag | off | | Adds `compose.gpu.yml`, which gives Ollama the NVIDIA GPU. Needs the NVIDIA Container Toolkit (Linux) or Docker Desktop GPU support (WSL 2). Use it with `--gpus`. |
| `--host-ollama` | `-HostOllama` | flag | off | | Adds `compose.host-ollama.yml`: the node uses the Ollama installed on the host (for its AMD GPU) through the allow-listing `ollama-guard` proxy; the bundled Ollama and model download are off. Declare the GPU with `--gpus`. Not with `--nvidia`/`--amd`. See [../features/host-ollama.md](../features/host-ollama.md). |
| `--amd` | `-Amd` (refused, explains `-HostOllama`) | flag | off | | Adds `compose.amd.yml`: the ROCm Ollama with `/dev/kfd` and `/dev/dri`; writes `P2P_RENDER_GID` and `P2P_VIDEO_GID` read from the host. Linux only (`-Amd` on Windows exits with an explanation). Not with `--nvidia`. Use it with `--gpus`. |
| `--preset` | `-Preset` | name | none | `minimal`, `dev`, `dev-debian12`, `dev-ubi9`, `dev-ubuntu2604`, `dev-all`, `dev-web`, `dev-systems`, `dev-data`, `gpu` | A bundle of existing options: `minimal` is node + Ollama only; `dev` and `dev-debian12` add the sandbox on Debian 12, `dev-ubi9` on UBI 9, `dev-ubuntu2604` on Ubuntu 26.04 (any `--lang`); `dev-all` runs all three at once (see `--sandbox` with a list); `dev-web`, `dev-systems` and `dev-data` add one toolkit image on Debian 12 (`dev-web-debian12`, `dev-systems-debian12`, `dev-data-debian12`; they run alone); `gpu` adds `--nvidia`. An explicit `--sandbox` or `--nvidia` wins over the preset. |
| `--sandbox` | `-Sandbox` | name or list | off | `base`, `dev-core-debian12`, `dev-core-ubi9`, `dev-core-ubuntu2604`, or several separated by commas (`base` only first, each once) | Also runs the sandbox runner, so a gateway with `GATEWAY_EXEC` on can run signed code jobs here ([sandbox-runner.md](../features/sandbox-runner.md)). Writes `COMPOSE_PROFILES=sandbox`, `P2P_NODE_SANDBOX_SOCKET`, `SANDBOX_TOOLKIT` and `P2P_SANDBOX_IMAGE`. Any `--lang` (since 2026-11-12; all five nodes forward `run_job`); only the Go node also takes runs with inputs by reference or workspace tools, so a gateway sends the others neither. `base` has `sh`, coreutils and Python; `dev-core-*` add git, gcc/g++/make, Python with pytest and Node.js. **A list runs one node + runner pair per OS** (multi-OS, below): the first entry is the primary pair, every other entry adds `compose.os.<os>.yml`. |
| `--sandbox-image` | `-SandboxImage` | image | build locally | `name[:tag][@sha256:<64 hex>]` | Use a published runner image. Needs `--sandbox`; required when `--image` is given with a single OS (nothing is built then), unless a release archive lists the runner image. Not allowed with several OSes. Warns when it is not pinned by digest. When it is pinned by digest, the script also writes `P2P_SANDBOX_IMAGE_DIGEST=sha256:<digest>` to `.env`, so the runner reports the digest for the signed toolchain manifest check (docs/features/toolchain-manifests.md). |
| `--web` | `-Web` | mode | off | `docs`, `open` | Also runs the web runner and its egress proxy (profile `web`), so a gateway with `GATEWAY_NET_TOOLS` on can read public pages through this machine with `web_fetch` ([web-fetch.md](../features/web-fetch.md)). Since 2026-11-12. `docs`: documentation and package sites only (the built-in list), the safer choice; `open`: every public host. Private and LAN addresses are refused in both. Writes `web` into `COMPOSE_PROFILES`, `P2P_NODE_WEB_SOCKET`, `P2P_EGRESS_MODE`, the two host lists (empty) and your limits (`P2P_EGRESS_RATE_PER_MIN=60`, `P2P_EGRESS_MAX_MB_PER_DAY=500`). Go node only (exit 2 for another `--lang`); with several OSes only the first node gets it. With `--image` or `--no-build` the images `p2p-ai/web-runner:dev` and `p2p-ai/egress:dev` must already be on this host (exit 1 otherwise, before anything is written), because release archives do not list them yet. |
| `--no-build` | `-NoBuild` | flag | off | | Do not build images; use the `p2p-ai/*` images already on this host (a registry pull or a release archive). Implied by `--image`. With several OSes the runner images `p2p-ai/sandbox:dev-core-<os>` must be present, and the relay image `p2p-ai/egress:dev` unless a release archive lists it. |
| `--cpu-cores` | `-CpuCores` | integer | detected | 1-4096 | CPU cores reported to the gateway. |
| `--ram-gb` | `-RamGb` | number | detected | above 0, 2 decimals | RAM in GiB reported to the gateway. |
| `--compose-file` | `-ComposeFile` | file name | none | `*.yml` in `deploy/peer-node/`, no path | Extra Compose override, added to `COMPOSE_FILE` (repeatable). Used by the TLS attach test. |
| `--no-gateway-check` | `-NoGatewayCheck` | flag | off | | Skips step 5. Use it only when the gateway is not reachable yet; the node still verifies the certificate and every signed job. |
| `--no-start` | `-NoStart` | flag | off | | Writes the files and stops before step 7. |
| `--force` | `-Force` | flag | off | | Replaces `.env`, the key file and the token. The node's identity key (in the `node_data` volume) is always kept. |
| `-y`, `--yes` | `-Yes` | flag | off | | Never prompts; a missing value is an error. For automation. |
| `-h`, `--help` | `Get-Help .\setup.ps1 -Full` | | | | Usage. |

### Security of each option

* `--no-gateway-check` removes the early check that you were given the real gateway's key. The node still refuses jobs not signed by the key in `gateway/gateway_public_key_hex`, so a wrong key fails closed (no work), but you lose the clear early error.
* `--ca-file` trusts that CA for this gateway connection. Use the CA the operator gave you, never one from an untrusted source.
* `--image` without a digest can change under you when the tag is re-pushed.
* `--compose-file` changes what runs. The script accepts only a plain file name inside `deploy/peer-node/` (CWE-22). Do not add overrides you did not review; the shipped `compose.tls-test.yml` is for tests only.
* `--sandbox` lets the gateway run code on this machine, inside the runner container only: no network, its own non-root user, read-only root, no capabilities, memory, CPU and process limits, and only jobs the gateway signed. Leave it off unless you want to offer that. Without it the node refuses every code job.
* `--web` lets the gateway's users read public web pages through your internet connection. The runner has no folder of this machine and no way out but the egress proxy, and the proxy connects only to public addresses, so your LAN, your router and this machine stay out of reach; nothing is published on a port. Your limits per minute and per day apply to everything. `open` lets a model read any public site; keep `docs` unless you want that. A machine that has a public address of its own: in mode `open` its services on that address are reachable like any public host, so keep `docs` there or block that name.
* Several OSes mean several runners on one machine: each keeps every limit of the single runner (no network, own UID, read-only root, no capabilities, limits), and each pair is its own node with its own identity, so the gateway operator approves each OS separately. Ask for only the OSes you want to offer.
* `--gateway-on-lan` lets the relay connect to a private address, for the one gateway target only; every other host and port stays refused. Use it only when the gateway really is on your LAN, a VPN or this machine. Loopback, link-local and cloud metadata are never opened.
* `--lang` other than `go` gives up the relay: that node container sits on an ordinary bridge and can reach your LAN, router and this machine. The script says so every time. Prefer the Go node (the default).
* There is **no option to switch TLS verification off**.

## Several operating systems in one call (multi-OS)

```bash
deploy/peer-node/setup.sh --gateway-url https://gw.example.org:8090 --gateway-id p2p-gateway \
    --pubkey 3f1c...9a2e --token-file ~/Downloads/enroll_token --name rig-01 \
    --sandbox dev-core-debian12,dev-core-ubi9,dev-core-ubuntu2604        # or --preset dev-all
```

Starts one `ollama` and three pairs: `p2p-node` + `sandbox` (Debian 12), `p2p-node-ubi9` + `sandbox-ubi9`, `p2p-node-ubuntu2604` + `sandbox-ubuntu2604`. The gateway operator sees three nodes, `rig-01-debian12-<6 hex>`, `rig-01-ubi9-<6 hex>` and `rig-01-ubuntu2604-<6 hex>`, each with its own identity key (volume `node_data_<os>`), approves them one by one, and a run with `"requirements": {"distro": "rhel"}` (the `ID` in the image's `/etc/os-release`: `debian`, `rhel` for UBI 9, `ubuntu`) goes to the pair whose runner reports that OS ([peer-capabilities.md](../features/peer-capabilities.md)). The extra pairs come from `compose.os.<os>.yml`; `COMPOSE_FILE` in `.env` lists them. The `--name` may be at most 52 characters because a suffix is added. Memory: each node container is limited to 512 MiB and each runner to `P2P_SANDBOX_MEM_GB` (default 1 GiB), on top of Ollama's `P2P_OLLAMA_MEM_GB`; start with one or two OSes on a small machine.

## Files written

| Path | Mode (Linux/macOS) | Windows | Secret | Content |
|---|---|---|---|---|
| `deploy/peer-node/.env` | 0600 | inherited | no | Settings, see [peer-node-compose.md](../configuration/peer-node-compose.md). `COMPOSE_FILE` lists the Compose files (with several OSes also `compose.os.<os>.yml`, and `P2P_NODE_NAME_<OS>`). |
| `deploy/peer-node/gateway/` | 0755 | inherited | no | Public files, mounted read-only at `/gateway`. |
| `gateway/gateway_public_key_hex` | 0644 | inherited | no | The gateway's public key. |
| `gateway/ca.pem` | 0644 | inherited | no | With `--ca-file` only. |
| `deploy/peer-node/secrets/` | **0700** | **ACL: current user only, no inheritance** | | Keeps other host users away from the token. |
| `secrets/enroll_token` | 0644 inside the 0700 folder | inside the protected folder | **yes** | The token and a newline. UTF-8 without BOM. |

Why the token file is 0644: Compose bind-mounts it into the node container, which runs as UID 10001. On Linux a 0600 file owned by your user is unreadable there. The 0700 folder is what keeps other host users out, the same pattern Kubernetes uses for mounted secrets. All files are written to a temporary file and renamed, so a half-written file never appears.

## Environment variables

None are read for settings. `LC_ALL=C` is set inside `setup.sh` so the allow-lists match bytes. Docker's own variables (`DOCKER_HOST`, `DOCKER_CONTEXT`) apply as usual.

## Exit codes and output

| Code | Meaning |
|---|---|
| 0 | Node started (or files written with `--no-start`) |
| 1 | Usage: unknown option, token on the command line, existing `.env` without `--force` |
| 2 | Invalid value |
| 3 | Host check failed: Docker or Compose missing, daemon not reachable, TLS check not available |
| 4 | Gateway check failed: unreachable, certificate not trusted or wrong host name, key, id or pin mismatch |
| 5 | `docker compose` failed, or `p2p-node`, the gateway relay, the sandbox runner, `egress` or `web` did not start (its last 40 log lines are printed) |

Progress lines start with `==>`; errors and warnings start with `setup:` on standard error. The token is never printed.

## Examples

A gateway on your own LAN (or on this machine), so the relay may connect to its private address:

```bash
deploy/peer-node/setup.sh --gateway-url https://192.168.1.20:8090 --gateway-id lab-gw \
    --pubkey 3f1c...9a2e --token-file ~/Downloads/enroll_token --ca-file ~/gw/ca.pem --gateway-on-lan
```

```powershell
.\deploy\peer-node\setup.ps1 -GatewayUrl https://host.docker.internal:8090 -GatewayId lab-gw `
    -PubKey 3f1c...9a2e -TokenFile $HOME\Downloads\enroll_token -CaFile $HOME\gw\ca.pem -GatewayOnLan
```

Basic, a gateway with a public (Let's Encrypt or similar) certificate:

```bash
deploy/peer-node/setup.sh --gateway-url https://gw.example.org:8090 --gateway-id p2p-gateway \
    --pubkey 3f1c...9a2e --token-file ~/Downloads/enroll_token
```

Letting the gateway's `web_fetch` read documentation sites through this machine (proxy mode `docs`), next to a code runner:

```bash
deploy/peer-node/setup.sh --gateway-url https://gw.example.org:8090 --gateway-id p2p-gateway \
    --pubkey 3f1c...9a2e --token-file ~/Downloads/enroll_token --sandbox dev-core-debian12 --web docs
# later: your limits and the hosts the proxy saw (host names only, never paths)
grep '^P2P_EGRESS_' deploy/peer-node/.env
cd deploy/peer-node && docker compose logs egress
```

```powershell
.\deploy\peer-node\setup.ps1 -GatewayUrl https://gw.example.org:8090 -GatewayId p2p-gateway `
    -PubKey 3f1c...9a2e -TokenFile $HOME\Downloads\enroll_token -Web docs
```

Offering code jobs on all three OSes at once (one shared Ollama):

```bash
deploy/peer-node/setup.sh --gateway-url https://gw.example.org:8090 --gateway-id p2p-gateway \
    --pubkey 3f1c...9a2e --token-file ~/Downloads/enroll_token --preset dev-all
```

Offering code jobs as well, with the dev-core toolkit (any `--lang`):

```bash
deploy/peer-node/setup.sh --gateway-url https://gw.example.org:8090 --gateway-id p2p-gateway \
    --pubkey 3f1c...9a2e --token-file ~/Downloads/enroll_token --sandbox dev-core-debian12
```

A GPU machine, a private CA and a pin:

```bash
deploy/peer-node/setup.sh --gateway-url https://gw.lab.internal:8090 --gateway-id lab-gw \
    --pubkey-file ~/gw/gateway_public_key_hex --token-file ~/gw/enroll_token \
    --ca-file ~/gw/ca.pem --pin 5a02...5632 \
    --nvidia --gpus "nvidia:RTX 4090:24" --models llama3.2:3b,qwen2.5:7b --name rig-01
```

Automation, token from a secrets manager, published image:

```bash
vault kv get -field=enroll_token secret/p2p/gw | deploy/peer-node/setup.sh -y --token-stdin \
    --gateway-url https://gw.example.org:8090 --gateway-id p2p-gateway --pubkey "$GW_PUBKEY" \
    --image ghcr.io/example/p2p-node-go@sha256:<digest>
```

Windows:

```powershell
.\deploy\peer-node\setup.ps1 -GatewayUrl https://gw.example.org:8090 -GatewayId p2p-gateway `
    -PubKey 3f1c...9a2e -TokenFile $HOME\Downloads\enroll_token -Nvidia -Gpus "nvidia:RTX 4090:24"
```

If PowerShell refuses to run the script because of the execution policy, run it for this one call only: `powershell -ExecutionPolicy Bypass -File .\deploy\peer-node\setup.ps1 ...`. Do not change the machine-wide policy.

After the first run, day-to-day commands are plain Compose: `cd deploy/peer-node && docker compose logs -f p2p-node`, `docker compose down`, `docker compose up -d`.

## How it is secure

| Threat | Control | Reference |
|---|---|---|
| Token seen in `ps`, shell history or logs | No token argument; file, stdin or hidden prompt; never printed | CWE-214, CWE-532 |
| Token read by other users of the host | `secrets/` is 0700 (Linux, macOS) or a user-only ACL (Windows) | CWE-732, NIST AC-6 |
| Wrong gateway or a man in the middle | https only, certificate verified (system store or the given CA, host name always checked), live key and id compared with the operator's values, optional pin | CWE-319, CWE-295, CWE-345, NIST SC-8 |
| Injection into `.env` or the node config | Every value allow-listed; no quotes, newlines or shell characters can pass | CWE-20, CWE-74 |
| Override file pointing outside the folder | Plain file names only | CWE-22 |
| Half-written files | Temporary file plus rename | CWE-367 |
| Running more than needed | Normal user; Compose file keeps every container non-root, without capabilities, read-only | NIST AC-6, CIS Docker 5.x |
| The node container reaches the LAN, the router or the host | The relay target is derived from `--gateway-url` only; loopback and link-local are refused, a private address needs `--gateway-on-lan`; the Go node gets no network but `backend` and `relay_internal`; another `--lang` is warned about every run | NIST SC-7, CWE-918, CWE-441 |
| A start without a build pulls a relay image by name from a registry | The relay image comes from a digest-pinned release line or must be on this host; checked before anything is written | CWE-494, SLSA |

TLS 1.2 is the minimum for the check: `curl --tlsv1.2` in `setup.sh`, `SslProtocols.Tls12` (plus 1.3 on PowerShell 7) in `setup.ps1`. Following these controls does not by itself make a deployment compliant with any standard.

## Verification (2026-11-08)

* **Windows full start against a TLS gateway (2026-11-12, PC, Docker Desktop):** `scripts/setup-ps1-pc-check.sh` ([commands/setup-ps1-pc-check.md](setup-ps1-pc-check.md)) runs `setup.ps1` in PowerShell 5.1 and 7 against `deploy/gateway/compose.yml` with TLS and approval on: the refusals, a single node with `-HostOllama` (approve, chat answered by the host's `llama3.2:1b`, revoke) and `-Preset dev-all` (three node + runner pairs, loopback-only runners, three peer ids). 65 of 65 ([run](../../HistoryTest/runs/2026-11-12_084500Z_peer-node_03f85a6/RUN.md)). It found that `-HostOllama` with several OSes failed in Compose; fixed with `compose.host-ollama.os.<os>.yml`.

* `shellcheck` 0.11.0: clean.
* `scripts/peer-node-tls-test.sh` on Linux Docker Engine 29.9.2 runs `setup.sh` against the real gateway Compose file with TLS: refuses `http://`, a wrong key, a wrong pin and a token argument; sets up and starts the node; `secrets/` is 0700 and the token is not in `.env`. See [peer-node-tls-test.md](peer-node-tls-test.md).
* `setup.ps1` on Windows 11, in Windows PowerShell 5.1 and PowerShell 7, against an https stand-in for the identity endpoint with a test CA: 15/15 checks each (http, token argument, bad GPU value and override path refused; unknown CA, host name mismatch, wrong key, wrong id and wrong pin refused; valid run writes the files; existing `.env` kept; token UTF-8 without BOM with LF; `secrets` ACL has one rule and no inheritance; token not in `.env`; `docker compose config` reads the written `.env` with the GPU override). The full start on Windows (model download and containers) was not run in this test.

* `--sandbox` (2026-11-08, cloud Linux container): `setup.sh --no-start --no-gateway-check -y` with `--sandbox dev-core-debian12` writes the four sandbox lines and `docker compose config --services` then lists `sandbox`; without `--sandbox` the lines are commented out and only `ollama` and `p2p-node` are listed; `--sandbox evil` and `--sandbox base --lang rust` exit 2. `scripts/peer-node-tls-test.sh --sandbox` then ran `setup.sh --sandbox base` against a TLS gateway: the runner started, had only loopback, and the smoke's sandbox checks passed (38/38). `setup.ps1 -Sandbox` was not run (no PowerShell in that container).

* Multi-OS (2026-11-10, cloud Linux container, Docker Engine 29.9.2): `setup.sh` option checks (`--preset dev-all` writes the three pairs, the shared names and `COMPOSE_FILE`; a repeated OS, `base` after the first entry, an unknown OS, `--sandbox-image` with a list and `--lang rust` all exit 1 or 2); `docker compose config` lists `ollama` plus three node and three runner services; `scripts/compose-hardening-check.py` 140 passed, 0 failed over the overrides; `scripts/peer-node-tls-test.sh --multi-os`: all six containers run, each runner has only loopback, and the TLS gateway lists three nodes with three different peer ids. That run used stand-in runner and mock Ollama images, because the images could not be built in that container (no route to the Debian snapshot archive), so it shows the wiring, not the toolchains in each OS image. `setup.ps1` multi-OS is the same logic but was not run (no PowerShell there).

* **Gateway relay (2026-11-12, cloud Linux container, Docker 29.9.2, Compose v5.6.1):** `scripts/test_peer_node_relay.py`, 12 tests: the rendered Compose layout for the Go node (only `backend` and `relay_internal`; the relay alone on `gateway_egress`, no port, internal networks without a host address), the relay target (443 by default), private addresses only with `--gateway-on-lan`, loopback, `localhost`, link-local, `0.0.0.0` and ports 0 and 70000 refused even with it, the direct layout and warning for `--lang python` with an extra OS, host-Ollama and extra pairs keeping the relay dependency, the release relay image (pinned taken, tag ignored), the missing local relay image stopping a `--no-build` start before anything is written, and `setup.ps1`'s address rules in PowerShell 7.4 (pinned Microsoft image, stub docker, no network) ([run](../../HistoryTest/runs/2026-11-12_211154Z_peer-node-relay_ce63d16/RUN.md)). `scripts/peer-node-tls-test.sh --sandbox --web` then ran the node behind the relay against a TLS gateway: the private address refused without the switch, the relay running and alone on `gateway_egress`, the node on internal networks only, both internal bridges without a host address, the relay tunnelling to the gateway's node port and refusing the API port, port 22, `1.1.1.1:443`, cloud metadata and `example.org`, no direct connection out of `relay_internal`, then smoke 49 checks and the web smoke 21 checks over https ([run](../../HistoryTest/runs/2026-11-12_211219Z_peer-node_ce63d16/RUN.md)). Not run yet: `setup.ps1` with the relay on Docker Desktop (queued for the PC: `scripts/setup-ps1-pc-check.sh` now passes `-GatewayOnLan` and checks the relay), the direct layout with a running non-Go node, and multi-OS behind the relay (both covered by the rendered-config tests only).

* `--web` (2026-11-12, cloud Linux container, Docker 29, Compose v5.6.1): `scripts/test_setup_images.py` checks the `.env` lines (one `COMPOSE_PROFILES` line for `sandbox,web`, everything commented out without `--web`, `--web all`, `--web DOCS`, `--web docs;id`, `--lang python --web docs` and `--lang rust --web open` exit 2 without writing `.env`); `scripts/peer-node-tls-test.sh --sandbox --web` and `--web` with proxy mode `open` ran `setup.sh --web` against a TLS gateway: both containers run, the runner is only on `web_internal`, the proxy publishes no port, the node joins neither web network, a documentation page arrived over https through the volunteer's proxy, and in mode `open` a public name for this host's own Docker bridge address was refused. HistoryTest runs `2026-11-12_012419Z_peer-node_b82545b`, `2026-11-12_012444Z_peer-node_b82545b`, `2026-11-12_012807Z_peer-node_b82545b`. `setup.ps1 -Web` was not run (no PowerShell in that container); it is queued for the test PC.

## Release archive images

Run from an unpacked peer-node release archive (`p2p-ai-peer-node-<version>/deploy/peer-node`), both scripts read the
archive's `RELEASE-IMAGES.env` (two folders up) by themselves ([../features/release-products.md](../features/release-products.md)):

| Option not given | Taken from `RELEASE-IMAGES.env` |
|---|---|
| `--image` | `P2P_NODE_IMAGE_<LANG>` for `--lang` (e.g. `P2P_NODE_IMAGE_PYTHON`) |
| `--sandbox-image` | `P2P_SANDBOX_IMAGE_<RUNNER>` for the first `--sandbox` entry (`base` -> `P2P_SANDBOX_IMAGE_BASE`, `dev-core-ubi9` -> `P2P_SANDBOX_IMAGE_DEV_CORE_UBI9`), and `P2P_SANDBOX_IMAGE_DIGEST` from its digest |
| (extra OSes of a `--sandbox` list) | `P2P_SANDBOX_IMAGE_DEV_CORE_<OS>`, written to `.env` as `P2P_SANDBOX_IMAGE_<OS>` and `P2P_SANDBOX_IMAGE_DIGEST_<OS>` |
| (the gateway relay, always) | `P2P_EGRESS_IMAGE`, written to `.env` as is (since 2026-11-12; the web profile's egress proxy uses the same image) |

An explicit option always wins. A value is used only when it is an image reference pinned by digest
(`name@sha256:<64 hex>`); a tag, anything with other characters or a missing line is ignored, and the usual default
(build locally, or the local `p2p-ai/*` image) applies. The file is read as text and never run. Each line taken is
printed (`==> Node image from RELEASE-IMAGES.env: ...`). Outside a release archive nothing changes.

## Troubleshooting

* **`cannot reach .../v1/node/identity over verified https`**: wrong address or port, a firewall, or a certificate your system does not trust. For a private CA pass `--ca-file`. Never switch to `http://`.
* **`the gateway's public key does not match`**: stop and ask the operator. Either you have an old key (the gateway's key changed) or you are not talking to the real gateway.
* **`the gateway reports id 'X', not 'Y'`**: use the id the gateway reports, after checking it with the operator.
* **`.env exists; rerun with --force`**: you already set up this folder. `--force` keeps the node identity.
* **`the Rust node does not support --ca-file or --pin yet`**: printed by installers from before 2026-11-12. The Rust
  node has its own `tls{...}` support since 2026-11-08 ([node-gateway-tls.md](../features/node-gateway-tls.md)), so
  current installers accept `--ca-file` and `--pin` with every `--lang`. Update the installer.
* **`--image starts without building, so --sandbox then needs --sandbox-image too (or a release archive that lists that runner image)`**: the release you unpacked has no signed image for that `--sandbox` choice (it was not published), or you passed `--image` outside a release archive. Pass `--sandbox-image <ref>@sha256:...`, pick a runner the release lists (`README-RELEASE.txt`), or drop `--image` to build locally.
* **Setup ends right after "Wrote ..." lines with exit 1 and no message (before 2026-11-12)**: a bug in `setup.sh` without `--amd` stopped it before `.env` was written. Update to a version from 2026-11-12 or later.
* **`--web needs --lang go`**: only the Go node forwards `web_fetch`; use `--lang go` (the default).
* **`--web without a build needs the images p2p-ai/web-runner:dev and p2p-ai/egress:dev`**: build them first (`cd deploy/peer-node && docker compose --profile web build web egress`), or run without `--image` / `--no-build` so they are built.
* **Exit 5 and `web (web runner) is not running`**: `docker compose logs web`; "default route" means it was attached to a network that is not internal (keep the shipped Compose file), "PUBKEY_FILE is missing" means `gateway/gateway_public_key_hex` is missing.
* **`--gateway-url has a private address; add --gateway-on-lan`**: the gateway is on your LAN, a VPN or this machine; add `--gateway-on-lan` (`-GatewayOnLan`). A public gateway never needs it.
* **`a loopback or link-local gateway cannot be reached from a container`**: `127.0.0.1` or `localhost` in a container is the container itself. Use this machine's LAN address, or `host.docker.internal` on Docker Desktop, with `--gateway-on-lan`.
* **`without a build the gateway relay needs the image p2p-ai/egress:dev`**: `cd deploy/peer-node && docker compose build gateway-relay`, or run without `--image` / `--no-build`, or use a release archive.
* **`warning: the <lang> node cannot use the gateway relay`**: expected for `--lang` other than `go`; see the security note above. Use `--lang go` to keep the node isolated.
* **Exit 5 and `the gateway relay is not running`**: `docker compose logs gateway-relay`; a target it cannot parse stops it at start.
* **Exit 5 and `model download failed`**: the machine cannot reach the Ollama registry, or the model name is wrong.
* **Windows: `cannot prepare the TLS check`**: the PowerShell runtime could not compile the small TLS helper. Update to .NET Framework 4.7.1+ or use PowerShell 7, or as a last resort pass `-NoGatewayCheck`.
