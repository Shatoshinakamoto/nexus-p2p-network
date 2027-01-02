# `p2pcompose`

The compose broker of a volunteer node ([features/compose-broker.md](../features/compose-broker.md)). Source:
`P2P-AI-Nodes/Go/cmd/p2pcompose/main.go`, `P2P-AI-Nodes/Go/internal/composebroker/`. Image:
`deploy/Dockerfile.compose-broker` (static binary on `scratch`, user 10007). Linux only (it runs in a container).

**Purpose:** runs gateway-signed `compose_up_test` commands, forwarded by the node, on the volunteer's Docker engine:
checks the compose document again, starts it on isolated networks, runs one check, reports, removes everything. It is
the only container of the volunteer stack that holds the engine's socket.

**Synopsis:** `p2pcompose [--check] [--healthcheck] [--socket-gid] [--version]`

**Privileges:** no root (it **refuses to run as root**, exit 2), no capability, **no network** (it refuses to start
with any interface but loopback, exit 2). It needs membership of the engine socket's group, which is root-equivalent
on the machine: see the accepted risk in [features/compose-broker.md](../features/compose-broker.md), section 3.
The overlay runs it as `10007:10001` (the node's group, so the node can open its socket) plus the socket's group.

## Flags

| Flag | Argument | Default | What it does | Security |
|---|---|---|---|---|
| `--check` | none | off | Reads every setting, checks the environment (not root, no network interface), asks the engine for its version, prints the info record as JSON and exits 0, or 2 when something is wrong. Opens no socket and runs nothing. | Use it before starting a changed configuration. |
| `--healthcheck` | none | off | Asks the running broker `GET /v1/compose/info` on `P2P_COMPOSE_SOCKET`; exit 0 or 1. For the compose healthcheck (the image has no shell). | Connects to the Unix socket only. |
| `--socket-gid` | none | off | Prints the numeric group of `P2P_COMPOSE_DOCKER_SOCKET` and exits (1 when it is missing or not a socket). Setup runs it in a throw-away container with the socket mounted, because on Docker Desktop that group exists only inside its VM. | Reads the socket's metadata, sends nothing to the engine. |
| `--remove-spaces` | none | off | Removes every workspace and saved copy that this program made from the engine and exits. Stop the broker first. | Deletes people's files for good. Touches only objects with the broker's label **and** name. |
| `--version` | none | off | Prints `p2pcompose <version>` and exits. | none |

No flag weakens a control. The one setting that does is `P2P_COMPOSE_ALLOW_NETWORK` below, and a node refuses a
broker started with it.

## Environment variables

| Variable | Type | Default | Allowed | What it does | Security |
|---|---|---|---|---|---|
| `P2P_COMPOSE_GATEWAY_ID` | word | none, **required** | `[A-Za-z0-9._-]{1,64}` | The gateway's `GATEWAY_ID`; commands signed for another gateway are refused. | CWE-345. |
| `P2P_COMPOSE_GATEWAY_PUBKEY_FILE` | path | none, **required** | a file holding 64 hex characters | The gateway's node-command public key (Ed25519), the node's `gateway_public_key_hex`. | A public key, not a secret. The broker verifies every command with it, so the node cannot make it run anything unsigned. |
| `P2P_COMPOSE_SOCKET` | absolute path | `/run/p2p-compose/compose.sock` | at most 100 bytes, no `..` | The broker's socket, created mode 0660. A socket left by an earlier run is replaced; any other file there is refused. | Put it on a volume shared with the node only. |
| `P2P_COMPOSE_DOCKER_SOCKET` | absolute path | `/var/run/docker.sock` | at most 100 bytes, no `..` | The engine's socket inside the container. | Root-equivalent. A rootless engine's socket is safer. |
| `P2P_COMPOSE_REGISTRIES` | list | `docker.io,ghcr.io,quay.io,registry.access.redhat.com` | 1-16 comma-separated DNS names; no address, port or `localhost` | Registries images may come from. | CWE-918: a list cannot point the engine at the LAN. See [files/compose-allowlist.md](../files/compose-allowlist.md). |
| `P2P_COMPOSE_MAX_SERVICES` | integer | `5` | 1-16 | Services in one test. | CWE-400. |
| `P2P_COMPOSE_MAX_TIMEOUT_S` | integer | `600` | 60-600 | Longest test, pulls included; a command's `timeout_s` above it is refused. Default per test 300 s. | CWE-400. |
| `P2P_COMPOSE_MEMORY_BUDGET_MB` | integer | `4096` | 256-65536 | Memory of all services of a test together (each service's limit comes from the sanitized document). | CWE-400, CWE-770. |
| `P2P_COMPOSE_CPU_BUDGET` | integer | `4` | 1-64 | CPUs of all services together. | CWE-400. |
| `P2P_COMPOSE_DISK_BUDGET_MB` | integer | `2048` | 256-65536 | Bytes all containers of a test may write to their own layers; measured every 5 s (outcome `disk_budget`). | CWE-400. |
| `P2P_COMPOSE_IMAGE_BUDGET_MB` | integer | `4096` | 256-65536 | Size of all images of a test (refused with `image_budget` after the pull). | CWE-400. |
| `P2P_COMPOSE_VOLUME_MB` | integer | `64` | 8-1024 | Size of each volume and in-memory mount (tmpfs, counted against memory). | CWE-400. |
| `P2P_COMPOSE_MAX_CONCURRENT` | integer | `1` | 1-2 | Tests at the same time; more get `resource_exhausted` (429). The node sends one at a time anyway. | CWE-400. |
| `P2P_COMPOSE_KEEP_IMAGES` | `0`/`1` | `0` | `0`, `1` | `1` keeps the images a test pulled as a cache; `0` removes images that were new to the engine. | `1` uses disk over time. |
| `P2P_COMPOSE_SPACES` | integer | `0` | 0-32 | Workspaces at the same time; 0 offers none ([features/peer-spaces.md](../features/peer-spaces.md)). | Off by default (NIST CM-7). Above 0, other people's programs run here. |
| `P2P_COMPOSE_SPACES_MEMORY_MB` | integer | `4096` | 256-1048576 | Memory of all workspaces together. | CWE-400. Keep it below the machine's free memory. |
| `P2P_COMPOSE_SPACES_CPUS` | integer | `4` | 1-256 | CPUs of all workspaces together. | CWE-400. |
| `P2P_COMPOSE_SPACES_DISK_MB` | integer | `10240` | 256-10485760 | What all workspaces together may write. | CWE-400; measured by a watchdog. |
| `P2P_COMPOSE_SPACES_MAX_TTL_S` | integer | `86400` | 300-2592000 | Longest life of a workspace. | CWE-404. |
| `P2P_COMPOSE_SPACES_MAX_IDLE_S` | integer | `3600` | 60-86400 | Longest unused time before it is frozen. | CWE-400. |
| `P2P_COMPOSE_SPACES_SNAPSHOTS` | integer | `4` | 0-64 | Saved copies kept. | CWE-770. |
| `P2P_COMPOSE_SPACES_SNAPSHOT_DAYS` | integer | `7` | 1-90 | Days a saved copy is kept. | CWE-404. |
| `P2P_COMPOSE_SPACES_ISOLATION` | word | `container` | `container`, `gvisor`, `vm` | Weakest isolation accepted. The last two need such a runtime in the engine; without it the broker offers no workspace. Register gVisor with `--overlay2=none`, or saved copies are not offered. | `gvisor` or `vm` for a public provider: a container shares the kernel (NIST SC-39). |
| `P2P_COMPOSE_SPACES_VM_IMAGE` | image | empty | a local image built from `deploy/vm/Dockerfile` | Offers the kind `vm`. | Never pulled; you build it. |
| `P2P_COMPOSE_SPACES_PACKAGES` | string | empty | a container name | Container of the package proxy. Set by `compose.spaces-packages.yml`. Empty = workspaces have no way out. | Only a running container labelled `io.p2p-ai.spaces-egress=1` is connected (NIST SC-7). |
| `P2P_COMPOSE_SPACES_DATA` | list | empty | at most 8 `NAME=VOLUME` pairs | Engine volumes a workspace may mount read-only, for example a dataset. | Names of volumes, never folders (CWE-668). Everyone who gets a workspace can read them. |
| `P2P_COMPOSE_SPACES_RELAY_IMAGE` | image | the broker's own image | an image with `/p2pcompose` | Carries web previews. | The relay has no network of its own beyond the workspace's. |
| `P2P_COMPOSE_ALLOW_NETWORK` | `0`/`1` | `0` | `0`, `1` | `1` lets the broker start although its container has a network interface. **INSECURE, DEV ONLY.** | The broker then reports network `attached`, and the node neither offers nor uses it. Never set it on a volunteer's machine. |

No variable holds a secret. A value out of range is an error (exit 2), never clamped.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Clean stop (SIGINT, SIGTERM: running tests finish their clean-up, up to 100 s), `--check` ok, `--healthcheck` ok, `--socket-gid`, `--version`. |
| 1 | Runtime failure (cannot create the socket), `--healthcheck` found no healthy broker, `--socket-gid` found no socket. |
| 2 | Invalid configuration, started as root, a network interface without `P2P_COMPOSE_ALLOW_NETWORK=1`, or a non-socket file at `P2P_COMPOSE_SOCKET`. |

## Output

Standard error, one line at start and one per test (UTC):

```
2026/11/12 15:02:11 p2pcompose 0.1.0: serving on /run/p2p-compose/compose.sock, engine 29.0.0 (API 1.47), network none, registries docker.io,ghcr.io,quay.io,registry.access.redhat.com
2026/11/12 15:02:30 compose: test ct_0123456789abcdef services=2 outcome=passed cleanup=complete ms=8123
2026/11/12 15:03:02 compose: test ct_fedcba9876543210 outcome=refused reason=registry ms=1
```

A line never holds the document, an image name, an environment value or a log (CWE-532). When the engine is not
reachable at start the broker says so and refuses tests until it is.

`--check` prints the info record (the same as `GET /v1/compose/info`) on standard output:

```json
{
  "engine": {"api_version": "1.47", "min_version": "26.0", "ok": true, "version": "29.0.0"},
  "limits": {"cpu_budget": 4, "disk_budget_bytes": 2147483648, "image_budget_bytes": 4294967296,
             "keep_images": false, "log_bytes": 16384, "max_concurrent": 1, "max_services": 5,
             "max_timeout_s": 600, "max_volumes": 32, "memory_budget_bytes": 4294967296,
             "output_bytes": 32768, "volume_bytes": 67108864},
  "network": "none",
  "registries": ["docker.io", "ghcr.io", "quay.io", "registry.access.redhat.com"],
  "tools": ["compose_up_test"],
  "version": "0.1.0"
}
```

## Socket API

For the node only; nothing else can open the socket.

| Route | Body | Answer |
|---|---|---|
| `GET /v1/compose/info` | none | The info record above. |
| `POST /v1/compose/test` | `{"envelope": SignedEnvelope}` holding a `compose_up_test` command, at most 512 KiB | `200 {"ok": true, "result": {...}}` for a test that ran (its `outcome` says whether it passed), or `{"ok": false, "error": {"code", "message", "reason"}}` with 400 (`invalid_argument`), 403 (envelope refused: `unauthenticated`, `permission_denied`, `expired`, `replay`; or `refused` by the plan), 429 (`resource_exhausted`), 503 (`unavailable`), 504 (`timeout`) or 502 (`pull_failed`, `internal`). |

Command fields, outcomes and reasons: [features/compose-broker.md](../features/compose-broker.md), section 2.

## Examples

```sh
# Basic: check a configuration inside the broker's container (network none, socket mounted).
docker run --rm --network none --user 10007:10007 --group-add "$(stat -c %g /var/run/docker.sock)" \
  -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD/keys:/keys:ro" \
  -e P2P_COMPOSE_GATEWAY_ID=p2p-gateway -e P2P_COMPOSE_GATEWAY_PUBKEY_FILE=/keys/gateway_public_key_hex \
  p2p-ai/compose-broker:dev --check

# Common: the socket's group on Docker Desktop, where it exists only inside the VM.
docker run --rm --network none --user 10007:10007 -v /var/run/docker.sock:/var/run/docker.sock \
  p2p-ai/compose-broker:dev --socket-gid

# Advanced: smaller tests on a small machine, only Red Hat and Quay images, images kept as a cache.
P2P_COMPOSE_MAX_SERVICES=3 P2P_COMPOSE_MEMORY_BUDGET_MB=1024 P2P_COMPOSE_CPU_BUDGET=2 \
  P2P_COMPOSE_REGISTRIES=registry.access.redhat.com,quay.io P2P_COMPOSE_KEEP_IMAGES=1 docker compose up -d
```

In the volunteer stack these variables go in `deploy/volunteer/.env`
([configuration/volunteer-compose.md](../configuration/volunteer-compose.md), "Docker tests overlay").

## Tests

```sh
cd P2P-AI-Nodes/Go
go test ./internal/composebroker/                                   # unit tests, fake engine
P2P_COMPOSE_IT_DOCKER=/var/run/docker.sock go test -v -run TestEngine ./internal/composebroker/
docker build -f ../../deploy/Dockerfile.compose-broker -t p2p-ai/compose-broker:dev ../..
P2P_COMPOSE_IT_IMAGE=p2p-ai/compose-broker:dev P2P_COMPOSE_IT_DOCKER=/var/run/docker.sock \
  go test -v -run TestBrokerContainer ./internal/composebroker/
```

The integration tests need a Linux Docker engine of 26.0 or later and pull `busybox` (pinned by digest) and
`quay.io/prometheus/busybox`. `P2P_COMPOSE_IT_PROBE_URLS` (optional, test only) adds addresses the test stack must
not reach: comma-separated `http://IPv4[:port][/path]`, at most 16, for example the LAN router and the machine's own
LAN address. Use it on Docker Desktop, where the engine runs in a VM and the test process's own addresses are not the
PC's:

```sh
# Docker Desktop (Windows, Git Bash): the tests in a Linux container that reaches the engine's socket.
MSYS_NO_PATHCONV=1 docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:/src" -w /src/P2P-AI-Nodes/Go \
  -e P2P_COMPOSE_IT_DOCKER=/var/run/docker.sock -e P2P_COMPOSE_IT_PROBE_URLS=http://192.168.1.1/,http://192.168.1.20:11434/ \
  golang:1.27.4-alpine go test -count=1 -v -run TestEngine ./internal/composebroker/
```

(The addresses above are examples: use your router's and your PC's.)

## `docker compose` flags used with the broker

| Flag | What it does here | Security |
|---|---|---|
| `-f compose.docker-tests.yml` (or `COMPOSE_FILE`) | Adds the broker and the node's socket setting. | Opt-in (NIST CM-7). |
| `--profile docker-tests` (or `COMPOSE_PROFILES`) | Starts the broker. Without it the node has the setting but no broker, and refuses tests. | Opt-in. |
| `up -d --wait` | Starts and waits for the healthchecks. | none |
| `down -v` | Removes the stack and its volumes, including the socket volume. Test objects are removed by the broker. | none |
