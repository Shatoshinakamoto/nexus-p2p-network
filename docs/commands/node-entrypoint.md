# `deploy/node-native-entrypoint.sh`

Container entrypoint of all five node images (`deploy/Dockerfile.node.{python,go,rust,typescript,cpp}`). It turns `P2P_NODE_*` environment variables into a node config file and starts the image's node.

## Synopsis

```
node-native-entrypoint.sh [run]          # default: validate, write /tmp/node.json, exec the node
node-native-entrypoint.sh <args...>      # anything else goes straight to the node, e.g. --version
```

The images run it as `ENTRYPOINT ["/bin/sh", "/app/node-native-entrypoint.sh"]` with `CMD ["run"]`, so `docker run --rm p2p-ai/node:go --version` prints the node version.

**Privileges:** runs as the image's unprivileged user (UID 10001). It needs to write only `/tmp` (tmpfs) and the node writes `/data`.

## Environment variables

| Variable | Required | Allowed values | Description and security impact |
|---|---|---|---|
| `P2P_NODE_LANG` | set by the image | `cpp`, `go`, `rust`, `typescript`, `python` | Picks the fixed command to run. Anything else exits 2. |
| `P2P_NODE_NAME` | no (`docker-live-node`) | `[A-Za-z0-9._-]{1,64}` | Node name. |
| `P2P_NODE_GATEWAY_URL` | yes | `http(s)://host[:port]` | The gateway's node port (`GATEWAY_NODE_LISTEN`). |
| `P2P_NODE_REQUIRE_HTTPS` | no (`0`) | `0`, `1` | `1` refuses any URL that is not `https://` (CWE-319). The peer-node Compose file sets `1`. |
| `P2P_NODE_GATEWAY_ID` | yes | `[A-Za-z0-9._-]{1,64}` | Must equal the gateway's `GATEWAY_ID`. |
| `P2P_NODE_GATEWAY_PUBKEY_FILE` | yes | readable file with 64 lowercase hex (whitespace trimmed) | The gateway's public node key. |
| `P2P_NODE_ENROLL_TOKEN_FILE` | one of these two | absolute path, `[A-Za-z0-9._/-]` | **Preferred.** File holding the enrollment token (for example a Compose secret at `/run/secrets/enroll_token`). The node reads it itself. |
| `P2P_NODE_ENROLL_TOKEN` | one of these two | 16-512 printable ASCII, no spaces | **Dev only.** The token itself. Written to `/tmp/enroll_token` (0600, tmpfs), then removed from the environment before the node starts. |
| `P2P_NODE_TLS_CA_FILE` | no | absolute path to a readable file | CA bundle for an `https://` gateway. Needs an https URL. |
| `P2P_NODE_TLS_PIN_SHA256` | no | 64 lowercase hex, or up to four separated by commas (no spaces) | Pin of the gateway's leaf certificate, plus backups for a rotation. Needs an https URL. |
| `P2P_NODE_GATEWAY_PROXY` | no | `http://host:port`, host `[A-Za-z0-9.-]{1,253}`; Go node only; needs an `https://` gateway URL | Writes `"gateway_proxy"`: the node's gateway connection goes as a CONNECT tunnel through this relay (`p2pegress` mode `gateway`, the all-in-one stack's remote mode, added 2026-11-12). TLS stays end to end, so the relay sees no token or prompt (CWE-319). No user name, password or path can be given (CWE-522). Set for another language, with a plain-http gateway, or malformed, the entrypoint exits 2. Empty: a direct connection. |
| `P2P_NODE_OLLAMA_URL` | yes | `http(s)://host[:port]` | The node's own Ollama. |
| `P2P_NODE_MODELS` | yes | comma-separated tags, each `[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}` | Models the node serves. |
| `P2P_NODE_HEARTBEAT_S` | no (`1`) | 1-300 | Poll interval in seconds. |
| `P2P_NODE_MAX_CPU_UTIL_PCT` | no (node default 95) | 1-100, up to 3 decimals | CPU overload threshold. |
| `P2P_NODE_MAX_RAM_UTIL_PCT` | no (node default 95) | 1-100, up to 3 decimals | RAM overload threshold: above it the node refuses new model loads and jobs (NODE-SPEC 4). 100 turns the RAM check off. |
| `P2P_NODE_CPU_CORES` | no | whole number 1-4096 | CPU cores to report. Empty: the container's cgroup v2 CPU limit (`/sys/fs/cgroup/cpu.max`, rounded up), else the node's own count. |
| `P2P_NODE_RAM_GB` | no | above 0, up to 6 digits and 2 decimals, e.g. `15.5` | RAM in GiB to report. Empty: the container's cgroup v2 memory limit (`/sys/fs/cgroup/memory.max`), else the node's own detection. |
| `P2P_NODE_GPUS` | no | `none`, or up to 16 comma-separated `vendor:model:vram_gb` entries; vendor `nvidia`, `amd`, `intel`, `apple` or `other`; model `[A-Za-z0-9 ._()+-]{1,64}`; VRAM up to 4 digits and 2 decimals | GPUs to report, for example `nvidia:RTX 4090:24`. Needed in Compose, where the GPU belongs to the Ollama container and the node cannot see it. `none` reports no GPU and sets `P2P_NODE_GPU_PROBE=0` so no node probes. Empty: the node probes (finds nothing in most containers). |
| `P2P_NODE_MCP_NODE_PATH` | no | absolute path `/[A-Za-z0-9._/-]{1,255}` to an executable file; Go node only | Turns on workspace tools: writes `"mcp_host": {"enabled": true, "node_path": …}` ([features/node-workspace-tools.md](../features/node-workspace-tools.md)). The image must contain Node.js 22.13+; the repository's Go image has Node.js 22 at `/usr/local/bin/node`. Set for another language, or naming a missing or non-executable file, the entrypoint exits 2. Empty: tools stay off. |
| `P2P_NODE_MCP_READ_ONLY` | no | `0` (default) or `1`; needs `P2P_NODE_MCP_NODE_PATH` | `1` writes `"read_only": true`: only the read-only tools run. |
| `P2P_NODE_SELF_TRAINING` | no | `0` (default) or `1`; every node language | Idle-time self-training ([features/network-self-training.md](../features/network-self-training.md) section 2.3f, added 2026-11-12). `1` writes `"self_training": {"enabled": true, "kinds": ["eval"], ...}`: the node may answer the gateway's short evaluation questions for a model it has loaded already, only while its own readings say it is idle. It never trains, loads or downloads anything; `train` is never written. Off: no block, the node refuses all idle work. |
| `P2P_NODE_SELF_TRAINING_IDLE_AFTER_S` | no (node default 600) | whole seconds 60-86400, no leading zero; needs `P2P_NODE_SELF_TRAINING=1` | How long the node must be quiet before it reports idle (`idle_after_s`). |
| `P2P_NODE_SELF_TRAINING_MAX_MINUTES_PER_DAY` | no (node default 180) | 1-1440, no leading zero; needs the switch | Daily budget of idle work in minutes, local date (`max_minutes_per_day`). |
| `P2P_NODE_SELF_TRAINING_WINDOWS` | no (empty: any time) | 1-8 comma-separated `HH:MM-HH:MM` (00-23, 00-59, start and end different, may wrap midnight); needs the switch | Local times when idle work may run (`windows`), for example `22:00-07:00`. The container's local time is UTC unless the image is given a time zone. |
| `P2P_NODE_SELF_TRAINING_NEVER_ON_BATTERY` | no (node default `1`) | `0` or `1`; needs the switch | `1`: no idle work while the machine runs on battery or its power source cannot be read. The node reads `/sys/class/power_supply`, which a container sees from the host on Linux; Docker Desktop's VM shows no battery. |
| `P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS` | no (node default `0`) | `0` or `1`; needs the switch | In Compose the GPU belongs to the Ollama container, so the node reads no GPU figure and, with a model loaded, never counts as idle (`gpu_unknown_model_loaded`). `1` lets it go idle anyway: set it only where nothing else uses that GPU or model. |
| `P2P_NODE_PLATFORM` | no | `auto` (default), `off`, or an absolute path `/[A-Za-z0-9._/-]{1,255}` | Capability record v1 ([features/peer-capabilities.md](../features/peer-capabilities.md)). `auto` runs `/app/probe-platform.sh` ([probe-platform.md](probe-platform.md)) into `/tmp/platform.json`; if the probe fails, the node starts without a record and a warning is printed. `off` sends none. A path must be readable, or the entrypoint exits 2. The record is a routing hint and grants nothing. |
| `P2P_NODE_SANDBOX_SOCKET` | no | an absolute path `/[A-Za-z0-9._/-]{1,99}`; every node language | Unix socket of a `p2psandbox` runner ([features/sandbox-runner.md](../features/sandbox-runner.md)). Unset (default): the node refuses every `run_job`. Set: written as `sandbox_socket`, and the node forwards gateway-signed `run_job` commands to the runner. Only the Go node also takes runs with inputs by reference or workspace tools. |
| `P2P_NODE_WEB_SOCKET` | no | an absolute path `/[A-Za-z0-9._/-]{1,99}`; **Go node only** | Unix socket of a `p2pweb` web runner ([features/web-fetch.md](../features/web-fetch.md)). Unset (default): the node refuses every `web_fetch`. Set: written as `web_socket`, and the node forwards gateway-signed `web_fetch` commands to the runner, whose only way out is the egress proxy; the node itself never fetches a page. With `P2P_NODE_LANG` other than `go` the entrypoint exits 2 rather than ignore it (fail closed). |
| `P2P_NODE_COMPOSE_SOCKET` | no | an absolute path `/[A-Za-z0-9._/-]{1,99}`; **Go node only** | Unix socket of a `p2pcompose` compose broker ([features/compose-broker.md](../features/compose-broker.md)). Unset (default): the node refuses every `compose_up_test`. Set: written as `compose_socket`, and the node forwards gateway-signed `compose_up_test` commands to the broker, which alone holds the Docker engine's socket and has no network; the node itself never talks to the engine. With `P2P_NODE_LANG` other than `go` the entrypoint exits 2 rather than ignore it (fail closed). Added 2026-11-12. |
| `P2P_NODE_ROLE` | no (`both`) | `both`, `models`, `tools`; anything but `both` is **Go node only** | ADR-037 P3 (added 2026-12-01). Writes `"role"` (Go only). `models`: the node answers with its models and runs no tools. `tools`: the node runs sandbox, web, compose and workspace commands only and never asks Ollama; `P2P_NODE_OLLAMA_URL` defaults to a placeholder and `P2P_NODE_MODELS` may be empty. Another value, or a non-`both` role for another language, exits 2 (fail closed). |
| `P2P_NODE_MODEL_ENGINE` | no (node default `auto`) | `auto`, `ollama`, `nexus-proxy`; **Go node only** | ADR-038 E1 (added 2026-12-01). Writes `"model_engine"`. `auto` uses a NEXUS Engine proxy when its P2P-AI profile answers and Ollama otherwise; `ollama` never uses Nexus; `nexus-proxy` sends inference only to Nexus and needs `P2P_NODE_NEXUS_TOKEN_FILE`. `nexus-runtime` and anything else exit 2. |
| `P2P_NODE_NEXUS_URL` | no (node default `http://127.0.0.1:11435`) | `http(s)://host[:port]`; **Go node only** | Writes `"nexus_url"`. Same shape check as `P2P_NODE_OLLAMA_URL`; the node applies the NODE-SPEC 10.1 address policy on top. |
| `P2P_NODE_NEXUS_TOKEN_FILE` | no | absolute path of a readable file; **Go node only** | Writes `"nexus_token_file"`. SECURITY: mount the Nexus profile token as a secret file; the token itself is never accepted in the environment or written into the config (CWE-798, CWE-214). A missing file exits 2. |
| `P2P_NODE_UPSTREAMS_FILE` | no | absolute path of a readable file; **Go node only** | ADR-039 M1c (added 2026-12-02). Writes `"upstreams_file"`: the node's extra gateways (`gateway/upstreams.json` from `setup.sh --also-join`). The file holds no secret (tokens are file paths) and the node parses it strictly; a relative path, characters outside the path allow-list or a missing file exit 2 (CWE-20). |
| `P2P_NODE_UPSTREAM_MODE` | no (node default `main-first`) | `main-first`, `parallel`; **Go node only** | Writes `"upstream_mode"`. Anything else exits 2. |
| `P2P_NODE_HELP_DEV_ORCHESTRATORS` | no (node default `off`) | `off`, `ask`, `auto`; **Go node only** | Writes `"help_dev_orchestrators"`. Anything else exits 2; off unless the owner opts in (NIST CM-7). |
| `P2P_NODE_NEXUS_MAX_TOKENS` | no (node default 4096) | whole number 1-131072, no leading zero; **Go node only** | ADR-054 C1 (added 2026-12-04). Writes `"nexus_max_tokens"`. Set it to the proxy's `--p2p-max-tokens` / `NEXUS_P2P_MAX_TOKENS`; in `auto` a request asking for more goes straight to Ollama. Anything else exits 2. |
| `P2P_NODE_SERVE_PUBLIC_NETWORK` | no (`0`) | `0`, `1`; `1` is **Go node only** | ADR-037 P4 (added 2026-12-01). Writes `"serve_public_network"` (Go only). `1`: the node runs requests that reached its gateway from the public network; `0`: it refuses them (`origin_denied`) whatever the gateway says. Opt in (NIST CM-7). Another value, or `1` for another language, exits 2 (fail closed). |
| `P2P_NODE_CONCURRENCY_FROM_OLLAMA` | no (`0`) | `0`, `1`; `1` is **Go node only** | ADR-048 A7 (added 2026-12-12). Writes `"concurrency_from_ollama": true`: the node takes `max_concurrent_jobs` from `OLLAMA_NUM_PARALLEL` in its own environment (1 to 64, checked by the node; unset keeps the default). `deploy/volunteer/setup.sh` sets it to `1` with the bundled Ollama and a hardware-profile value. Another value, or `1` for another language, exits 2 (fail closed). |
| `P2P_NODE_TLS_PIN_ONLY` | no (`0`) | `0`, `1`; `1` is **Go node only** | ADR-037 P4 (added 2026-12-01). `1` writes `"pin_only": true` in `tls`: the gateway is trusted by `P2P_NODE_TLS_PIN_SHA256` alone, with no certificate chain (a volunteer gateway's own CA; the pin came from its signed advert). Needs `P2P_NODE_TLS_PIN_SHA256`, refuses `P2P_NODE_TLS_CA_FILE` (exit 2) | without a pin it would trust any certificate, so it is refused (CWE-295); never next to a CA file (CWE-636) |
| `P2P_NODE_OPEN_JOIN` | no (`0`) | `0`, `1`; `1` is **Go node only** | ADR-037 P4 (added 2026-12-01). `1`: join an open-enrollment gateway without any token; no `enroll_token_file` is written. `P2P_NODE_ENROLL_TOKEN` must be unset and `P2P_NODE_ENROLL_TOKEN_FILE`, when set, must name an empty file (the volunteer stack always mounts its secret; setup leaves it empty), else exit 2 | a token never goes to a gateway found through discovery (CWE-522) |

All three hardware values are claims. The gateway tiers nodes by them; with `GATEWAY_NODE_REQUIRE_APPROVAL=true` it believes at most what its operator approved ([features/node-approval.md](../features/node-approval.md)).

## What it writes

`/tmp/node.json`, owner-only, with: the values above, `identity_key_file` `/data/node-<lang>.key`, `enroll_token_file`, `allow_pull: false`, `auto_load: true`, `status_listen: 127.0.0.1:8081`, `platform_file` unless `P2P_NODE_PLATFORM=off` (or the probe failed), `sandbox_socket` when `P2P_NODE_SANDBOX_SOCKET` is set, `web_socket` when `P2P_NODE_WEB_SOCKET` is set, `compose_socket` when `P2P_NODE_COMPOSE_SOCKET` is set, `self_training` when `P2P_NODE_SELF_TRAINING=1`, `mcp_host` when `P2P_NODE_MCP_NODE_PATH` is set, and, when any hardware value is known, a `hardware` block with only those keys (`cpu_cores`, `ram_gb`, `gpus`). Every node fills in a missing or zero key from its own detection. Until 2026-11-08 the block was fixed at 2 cores, 4 GB and no GPU on every machine. The token is never written into the config. Field meanings: [P2P-AI-Nodes/spec/NODE-SPEC.md](../../P2P-AI-Nodes/spec/NODE-SPEC.md) section 10.

## Security

* Every value is checked against an allow-list with `grep -Eqx` under `LC_ALL=C` before it reaches the JSON file, and values with a newline are refused first, so no value can add JSON keys or shell syntax (CWE-20, CWE-74). Repeat bounds in the patterns stay at or below 255, the POSIX minimum that musl (Alpine, the Go image) enforces; the token's 512-character limit is checked as a length instead.
* Fails closed: any missing or bad value exits 2 before the node starts; there is no default gateway or token.
* The command it runs is a fixed word list per language, never taken from input.
* The token never appears in the config, in logs or in the node's environment (CWE-532, CWE-526). `docker inspect` still shows a token passed as `P2P_NODE_ENROLL_TOKEN`, which is why the file form is preferred outside development.
* TLS verification is never turned off; the CA file and pin only narrow trust.
* cgroup files are read with `read -r` and must be digits before any arithmetic, so a strange value is ignored rather than interpreted. GPU entries are split with globbing off (`set -f`) and their pattern allows no quote, backslash or control character, so the JSON they become cannot be broken out of (CWE-74).
* `exec` replaces the shell, so signals reach the node and it stops cleanly.
* Self-training is opt-in (NIST SP 800-53 CM-7): without `P2P_NODE_SELF_TRAINING=1` no block is written and any `P2P_NODE_SELF_TRAINING_*` setting is refused with exit 2, so a typo cannot leave an operator believing idle work is set up. Numbers must be plain digits within the node's closed ranges, windows must match the strict `HH:MM-HH:MM` pattern, and both switches must be `0` or `1`; the node checks the block again at start-up. Only `eval` is written (level B training waits for the maintainer's go-ahead).

## Exit codes

| Code | Meaning |
|---|---|
| 2 | A variable is missing or invalid (message on stderr names it). |
| other | Whatever the node returns (its own config errors also use 2). |

## Examples

```bash
# Dev: token in the environment (what docker-compose.yml does)
docker run --rm -e P2P_NODE_GATEWAY_URL=http://gateway:8090 -e P2P_NODE_GATEWAY_ID=p2p-gateway \
  -e P2P_NODE_GATEWAY_PUBKEY_FILE=/keys/gateway_public_key_hex -e P2P_NODE_ENROLL_TOKEN="$GATEWAY_ENROLL_TOKEN" \
  -e P2P_NODE_OLLAMA_URL=http://p2p-ollama:11434 -e P2P_NODE_MODELS=llama3.2:1b p2p-ai/node:go

# Production: token file, https only, pinned certificate
-e P2P_NODE_GATEWAY_URL=https://gateway.example.org:8090 -e P2P_NODE_REQUIRE_HTTPS=1 \
-e P2P_NODE_ENROLL_TOKEN_FILE=/run/secrets/enroll_token -e P2P_NODE_TLS_PIN_SHA256=<64 hex>

# A node whose Ollama container has the GPU and is limited to 8 cores and 32 GiB
-e P2P_NODE_CPU_CORES=8 -e P2P_NODE_RAM_GB=32 -e "P2P_NODE_GPUS=nvidia:RTX 4090:24"

# Idle-time self-training: evaluation questions at night only, at most an hour a day, on a node whose
# GPU sits in the Ollama container and serves nothing else
-e P2P_NODE_SELF_TRAINING=1 -e P2P_NODE_SELF_TRAINING_WINDOWS=22:00-07:00 \
-e P2P_NODE_SELF_TRAINING_MAX_MINUTES_PER_DAY=60 -e P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS=1

# Version only
docker run --rm p2p-ai/node:rust --version
```

## Verification

On 2026-11-07 the script was run, with its container paths mapped to local files, in front of the real Go, Rust, TypeScript, C++ and Python node binaries against the real gateway binary and a mock Ollama: every language attached and answered a chat, with the token from the environment (go, typescript, python) and from a file (rust, cpp); the token was absent from each node's process environment and from the config; `/tmp/enroll_token` was 0600; a missing token, a short token and TLS settings with an `http://` URL each exited 2.

On 2026-11-08 the hardware section was checked the same way: 35 cases with fake cgroup files (CPU and memory limits, "max", odd content, operator values winning over cgroup, GPU lists, `none` switching probing off, and values trying to inject JSON or shell, which exit 2), each producing valid JSON; the five-language run above was repeated and passed; and `deploy/smoke.py` passed against the real gateway and Go node with approval off (11/11) and on (16/16). In Docker on Windows 11 / Docker Desktop (`ca0e152`) every image reported its CPU cores and RAM to the gateway: `scripts/p2p.py docker-p2p` 193/0 per image, and `deploy/compose.yml` 11/11 with approval off and 16/16 with it on, per image.

Docker, 2026-11-07, Windows 11 / Docker Desktop: `scripts/p2p.py docker-p2p --node-lang <lang>` passed with every image, 189 checks each. The first Go image run found that musl refuses the `{16,512}` repeat bound and every token was rejected; after the fix the script was also run inside the Go image, where 26- and 512-character tokens were accepted and 513 characters, 15 characters and a token with a space exited 2.

On 2026-11-12 the self-training switch was checked the same way, with the container paths mapped to a temporary folder and a stand-in node command (`scripts/test_node_entrypoint.py`, 8 tests under dash: off by default, every setting, the limits, 42 bad values that must exit 2 before any config is written, sub-settings without the switch, the JSON still valid with other optional lines); every block it wrote was also accepted by the Python node's validator. Nine deliberate faults in the new section were each caught by those tests. Not run yet: busybox (the Alpine-based Go image) and a container on the PC; see the test evidence in [features/network-self-training.md](../features/network-self-training.md) section 12.
