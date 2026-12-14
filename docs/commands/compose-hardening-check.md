# `scripts/compose-hardening-check.py`

## Purpose

Checks that every service in a Compose file keeps the project's container hardening and has
resource limits. A new or edited service that forgets `cap_drop`, sets `seccomp=unconfined`, has
no memory limit or publishes a port on all interfaces fails the check.

It has two modes:

* **Static** (default): reads `docker compose config --format json` and checks each service
  definition. Needs the `docker` CLI with Compose v2, but no daemon, so it also runs in a cloud
  sandbox or before any image is built.
* **Running** (`--running PROJECT`): inspects the running containers of a Compose project, then
  reads `/proc/1/status` inside each container to confirm that the kernel really applies a seccomp
  filter (`Seccomp: 2`) and `no_new_privs` (`NoNewPrivs: 1`). Needs a Docker daemon.

## Synopsis

```
python3 -I scripts/compose-hardening-check.py [-f FILE]... [--profile NAME]... [--env-file FILE] [--placeholders] [--allow-public-ports]
python3 -I scripts/compose-hardening-check.py --running PROJECT [--helper-image IMAGE]
```

Run it from the repository root (relative `-f` paths are resolved by `docker compose`).

## Privileges

An ordinary user. Static mode only runs `docker compose config`. Running mode runs
`docker ps`, `docker inspect` and `docker exec <container> cat /proc/1/status`, so it needs access
to the Docker daemon (the `docker` group, Docker Desktop, or rootless Docker/Podman). It never
uses `sudo` and never changes a container.

## Options

| Option | Argument | Default | Allowed values | Description |
|---|---|---|---|---|
| `-f`, `--file` | path | `docker-compose.yml` | `[A-Za-z0-9_./\:-]`, up to 512 characters, not starting with `-` | Compose file. Repeat it for overlays, in the same order as for `docker compose`. |
| `--profile` | name | none | `[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}` | Include the services of this profile. Repeat it to check every profile. |
| `--env-file` | path | Compose default (`.env` next to the first file) | same as `-f` | Env file for interpolation. |
| `--placeholders` | none | off | | Gives the variables the Compose files require (`GATEWAY_ADMIN_KEY`, `GATEWAY_ENROLL_TOKEN`, `GATEWAY_SIGNING_KEY`, `GATEWAY_ID`, `P2P_NODE_NAME`, `P2P_GATEWAY_ID`, `P2P_NODE_MODELS`, `P2P_GATEWAY_NODE_URL`, `P2P_RELAY_TARGETS` for the peer node's gateway relay (since 2026-11-12), `P2P_DOCKER_SOCKET_GID` for the volunteer Docker tests overlay, and `SHARD_ADMIN_KEY` for the sharded test) the fake value `placeholder-not-a-secret` (or `https://gateway.invalid:8090`, and `gateway.invalid:8090` for the relay target) when they are unset. Use it to check a file without real secrets. Variables that are already set are left alone. Static mode only. |
| `--allow-public-ports` | none | off | | Accept published ports on all interfaces. **Security:** only for a host where a firewall or load balancer controls access; every file in this repository binds loopback only. |
| `--running` | Compose project name | none | `[a-z0-9][a-z0-9_-]{0,62}` | Check the running containers of this project instead of a file. |
| `--helper-image` | image name | none | `[a-z0-9][a-z0-9._/:@-]{0,199}` | Running mode only. For a container whose image has no `cat` (the `scratch` images: egress proxy, web runner, compose broker) when the engine's processes are not on this machine (Docker Desktop), read `/proc/1/status` with a throw-away container of this image in that container's PID namespace (`--pid container:ID`, no network, no capabilities, read-only, `no-new-privileges`). Pin it by digest. Added 2026-11-12. |

The script never prints the rendered config or the environment, which hold secrets (CWE-532).

## What it checks

Static mode, for each service:

| Check | Why | Reference |
|---|---|---|
| `cap_drop` contains `ALL` | No Linux capabilities | CIS Docker 5.3; NIST AC-6 |
| no `cap_add` outside the allow-lists | `CAP_ALLOWLIST` (every service) is empty; `SERVICE_CAP_ALLOWLIST` gives one named service its own entries | CIS Docker 5.3 |
| `devices` only from the allow-list | Host devices only when needed: `/dev/kfd` and `/dev/dri` (GPU overlays), `/dev/kvm` only for `windows` and `windows-prepare`; a device below one of these (for example `/dev/dri/renderD128`) counts as that entry | CIS Docker 5.17 |
| `security_opt` has `no-new-privileges:true` | setuid binaries cannot raise privileges | CIS Docker 5.25; CWE-269 |
| no `seccomp=unconfined`, `apparmor=unconfined`, `label=disable`, `systempaths=unconfined` | The Docker default seccomp profile, and AppArmor or SELinux where the host has them, stay on | CIS Docker 5.1, 5.2, 5.21 |
| not `privileged`; no host `network_mode`, `pid`, `ipc`, `uts`; no `docker.sock` mount (a service in `DOCKER_SOCKET_ALLOWLIST` may have it only with `network_mode: none`) | Container isolation | CIS Docker 5.4, 5.9, 5.15, 5.16, 5.20, 5.31 |
| `read_only: true` (except the read-write allow-list) | Immutable root filesystem | CIS Docker 5.12 |
| `mem_limit` and `pids_limit` set and above 0 | One container cannot exhaust host memory or processes | CIS Docker 5.10, 5.28; NIST SC-5 |
| published ports bind `127.0.0.1` or `::1` | No accidental exposure on the LAN | CIS Docker 5.13 |

Running mode, for each container: `CapDrop` contains `ALL`, not privileged, no unconfined
`SecurityOpt`, a memory limit and a pids limit, plus `Seccomp: 2` and `NoNewPrivs: 1` in
`/proc/1/status`.

### Allow-lists (in the script)

| List | Entry | Why | Added |
|---|---|---|---|
| `CAP_ALLOWLIST` | (empty) | No service needs a capability | 2026-11-08, this thread's PR |
| `READ_WRITE_ALLOWLIST` | `p2p-runtime-tests` | The C++ test binary may write scratch files next to itself (test profile only) | 2026-11-08 |
| `SERVICE_CAP_ALLOWLIST` | `windows`, `windows-prepare`: `SETUID`, `SETGID` | dockur/windows's passt and dnsmasq change to their own unprivileged users; without these two they stop (found in the cloud test, 2026-11-12). Requested by Pheonix ("with Windows" release). Accepted risk: [SECURITY-LOG.md](../SECURITY-LOG.md) 2026-11-12 "Windows VM container" | 2026-11-12, thread "Prebundle dev MCP tools and context pooling" |
| `SERVICE_CAP_ALLOWLIST` | `lab-sandbox-artex`: `SETUID`, `SETGID`, `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETPCAP`, `KILL` | ARTEX offline-lab engine, mode A (ADR-063 §8.3.2/8.3.3): the runner runs as container-root under a user namespace so ARTEX can setuid-drop its own agents and the driver can drop PostgreSQL to `postgres`; these are the capabilities those drops and the per-run file ownership need. No `NET_*`/`SYS_*`; `no-new-privileges` stays on; `network_mode: none`; no node key in this container. Accepted risk: [SECURITY-LOG.md](../SECURITY-LOG.md) 2026-12-12 "ARTEX engine, increment 3" | 2026-12-12, thread "Plan sandbox-only local pentest runs" |
| `DEVICE_ALLOWLIST` | `/dev/kfd`, `/dev/dri` | AMD ROCm and GPU render nodes for Ollama (`deploy/gpu/amd.yml`, the volunteer stack's GPU overlay) | 2026-11-12, same thread |
| `DEVICE_ALLOWLIST` + `KVM_SERVICES` | `/dev/kvm` for `windows`, `windows-prepare` only | hardware virtualization for the Windows VM ([features/volunteer-windows-vm.md](../features/volunteer-windows-vm.md)); any other service with `/dev/kvm` fails | 2026-11-12, same thread |
| `READ_WRITE_ALLOWLIST` | `windows`, `windows-prepare` | dockur writes its runtime files into `/run`, `/var` and `/etc` at start; the VM, not the container, runs the work | 2026-11-12, same thread |
| `DOCKER_SOCKET_ALLOWLIST` | `compose-broker` | The compose broker (`deploy/volunteer/compose.docker-tests.yml`) is the only holder of the Docker engine socket, for compose tests on the volunteer's engine (requested by Pheonix, 2026-11-11). The check still fails unless the service has `network_mode: none`. Accepted risk: [SECURITY-LOG.md](../SECURITY-LOG.md) 2026-11-12 "compose broker" | 2026-11-12, thread "Prebundle dev MCP tools and context pooling" |

Removed: `READ_WRITE_ALLOWLIST` `web` (added and removed 2026-11-08). The web app now runs with
`read_only: true` and size-capped `noexec` tmpfs mounts for `/tmp` and `/app/.next/cache`
([configuration/docker-compose.md](../configuration/docker-compose.md)), so the check enforces a
read-only root filesystem for it like for every other service.

Adding an entry needs a reason here and a `docs/SECURITY-LOG.md` entry, reviewed like any other
security change (NIST CM-3).

## Exit codes and output

One `PASS`, `FAIL` or `SKIP` line per service and check, then
`compose-hardening-check: N passed, M failed`.

| Code | Meaning |
|---|---|
| 0 | every check passed |
| 1 | at least one check failed |
| 2 | usage error, invalid argument, or `docker` failed (first stderr line printed) |

## Examples

Check every service of the root file, all profiles, without secrets:

```bash
python3 -I scripts/compose-hardening-check.py --placeholders -f docker-compose.yml \
  --profile p2p-node --profile p2p-test --profile test --profile cache --profile direct-ollama --profile init
```

The other Compose files:

```bash
python3 -I scripts/compose-hardening-check.py --placeholders -f deploy/compose.yml --profile test --profile sandbox
python3 -I scripts/compose-hardening-check.py --placeholders -f deploy/peer-node/compose.yml --profile init
python3 -I scripts/compose-hardening-check.py --placeholders -f deploy/sharded/compose.yml --profile init --profile test
```

A running stack (the project name is the `name:` in the file, or what `docker compose ls` shows):

```bash
docker compose -f deploy/compose.yml --env-file deploy/.env up --build --wait
python3 -I scripts/compose-hardening-check.py --running p2p-ai-integration
```

## Troubleshooting

* `error: docker exited 1: ... required variable GATEWAY_ADMIN_KEY is missing a value`: pass
  `--env-file` or `--placeholders`.
* `FAIL <svc>: running: read /proc/1/status`: the image has no `cat` (the `scratch` images). On a
  Linux host the script reads `/proc/<host pid>/status` by itself; on Docker Desktop pass
  `--helper-image` with a small image that has `cat`, pinned by digest (for example `busybox@sha256:...`).
* `Seccomp=0` in running mode: the daemon runs without seccomp (`docker info` shows no
  `seccomp` under Security Options) or the container was started with `seccomp=unconfined`
  outside this file. Do not disable seccomp to make something work; find the syscall instead.
* On Docker Desktop (Windows, macOS) AppArmor is not available inside the VM; the default
  seccomp profile still applies, and running mode checks it.
