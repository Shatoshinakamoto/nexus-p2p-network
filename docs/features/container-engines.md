# Container engines: Docker or Podman

Added 2026-11-21 (owner's request: "include docker/podman alternative instead of using wsl ourselves").
Plan and decisions E1-E4: [plan doc](https://claude.ai/artifact/5FbLL4pMEML7jmanzduUnj).
Status: W1 (engine setting), W2 (volunteer stack on Podman) and W3 (desktop app) built; W5 (test scripts follow
the setting) built 2026-11-23; W4 (Windows Hyper-V podman machine) works since
2026-11-23: the volunteer stack runs there with its limits and passes both isolation probes (section 8); a local CI
job on Podman to follow.

## 1. Overview

The project never calls `wsl.exe` itself. On Windows, WSL came in only through Docker Desktop, whose engine
runs in a WSL 2 VM, because every tool hard-coded the `docker` command. This feature lets every
container step run on **Docker or Podman**, chosen by one setting:

```
P2P_CONTAINER_ENGINE = auto | docker | podman     (default auto)
```

`auto` takes the first engine whose `info` answers, **Docker before Podman** (owner's choice E1), so existing
Docker setups see no change. When neither answers it takes the first one installed, so that engine's own
error reaches the user. Podman runs compose files through `podman compose` with the **Docker Compose v2
provider** (owner's choice E2).

Podman is the Red Hat ecosystem's rootless engine (CLAUDE.md section 1). On Windows and macOS it runs in a
`podman machine` VM (WSL 2 or Hyper-V on Windows); on Linux it runs natively without a daemon.

## 2. How it works

```mermaid
flowchart LR
  S[P2P_CONTAINER_ENGINE / --engine] --> C{allow-list<br/>auto, docker, podman}
  C -- other --> X[refused, exit 2 / EngineError]
  C -- docker/podman --> I{installed?}
  C -- auto --> A[docker info, then podman info]
  A --> F[first that answers, else first installed]
  I --> E[engine command]
  F --> E
  E --> V[flavor: docker or podman<br/>also a podman-docker shim]
  V --> T[setup.sh / p2p.py / release.py / release_app.py]
```

| Piece | What it does |
|---|---|
| `scripts/container_engine.py` | Shared choice for the Python tools: `choose()`, `flavor()`, `compose()`, `child_env()`, `userns_args()` |
| `deploy/volunteer/setup.sh` | `--engine E` (or the variable); all engine calls go through `${ctr_cmd}`; Podman variants for the engine kind, the bridge gateway, memory and the internal-network check; adds `compose.podman.yml` |
| `deploy/volunteer/compose.podman.yml` | Podman-only overlay: the sandbox's tmpfs mounts use Podman's `U` option instead of Docker's `uid=`/`gid=` (Podman refuses those) |
| `deploy/volunteer/options.json` | New `engine` option (advanced group; Podman marked experimental), so the desktop app and the run-without-the-app page show it |
| `scripts/p2p.py` | Compose calls, volumes and `doctor` follow the setting; `doctor` names the backend (`podman`, `podman-machine-wsl2`, `podman-machine-hyperv`) |
| `scripts/release.py`, `scripts/release_app.py` | Image builds, tool containers, saves and the Linux installer build follow the setting; rootless Podman gets `--userns=keep-id` so output files stay the caller's. `publish` still needs Docker (buildx) |
| Desktop app (`P2P-AI-Desktop`) | `core/src/engine.rs` reads `P2P_CONTAINER_ENGINE` from the setup's `.env` (setup.sh writes the engine it used) or the app's environment, else Docker then Podman. Status, Start/Stop, logs, probes and the NAT check run that engine; the host line names it; Open reads the `engine` option back |
| `scripts/container-engine.sh` (W5) | Sourced by the shell test scripts: picks the engine like `container_engine.py`, defines `docker` as `podman` on Podman, and `p2p_default_net`, `p2p_net_gateway`, `p2p_net_isolated` where inspect output differs ([command page](../commands/container-engine-sh.md)) |
| Test scripts (W5) | 13 Python e2e scripts run `container_engine.choose()`; tmpfs owners come from `container_engine.tmpfs_owner()` (`uid=`/`gid=` on Docker, `U` on Podman); 10 shell scripts source the helper above |
| `scripts/check-dockerfile-pins.py` | New rule D9: every pinned image names its registry (Podman refuses short names without an alias) |

Podman differences handled:

| Difference | Handling |
|---|---|
| Short image names (`golang:1.27`) need a registry | All images are `docker.io/library/...`, `docker.io/ollama/ollama` etc.; rule D9 keeps it that way |
| tmpfs `uid=`/`gid=` refused | `compose.podman.yml` uses `U` (chown to the container user) |
| No `com.docker.network.bridge.inhibit_ipv4` | Internal networks carry a gateway address; see section 3 |
| `CMD` healthcheck arguments split at spaces (Podman 4.9 to 5.6, via the Docker-compatible API) | Healthcheck probes in the volunteer compose files are written without spaces (`__import__('urllib.request')...`) |
| `podman info` fields differ | `Host.MemTotal`, `Host.ServiceIsRemote`, `Version.Version` used on Podman |
| Default network is `podman`, not `bridge` | Bridge gateway read from `network inspect podman` |
| `podman compose` prints a provider banner on every call | `PODMAN_COMPOSE_WARNING_LOGS=false` |
| Image ids without `sha256:` | `release.py` adds the prefix |
| Rootless uid mapping | `--userns=keep-id` for tool containers that write into a bind mount |

## 3. How it is secure

* **Allow-list** (CWE-78, CWE-88): the engine is one of two fixed command names. Paths, extra arguments or
  shell text in `P2P_CONTAINER_ENGINE` are refused and never echoed (CWE-117). Argument lists only, no shell.
* **Internal networks fail closed on rootful Podman** (NIST SC-7, CM-6). Docker gets `inhibit_ipv4` so an
  internal network has no host address. Podman has no such option. Tested 2026-11-21 on Podman 5.6:
  * rootful: a container on an internal network reached a host service listening on all addresses through
    the bridge gateway. `setup.sh` stops the stack with exit 5.
  * rootless: the bridge and its gateway sit in Podman's own network namespace. The gateway, the host's
    address, `169.254.1.2` and `host.containers.internal` were all unreachable from an internal network
    (the same listener was reachable when host access was mapped on purpose, so the test could see it).
    Setup allows rootless Podman. `podman machine` is rootless by default.
  * Anything other than a clear `Rootless=true` from `podman info` counts as rootful.
* **Resource limits stay on** (CWE-400, NIST SC-6; added 2026-11-22). Rootless Podman without delegated `memory`,
  `pids` and `cpu` controllers is refused (exit 3), so the stack never starts without its limits. Correction: the
  2026-11-21 cloud rootless run was on cgroup v1 with no controllers, so its containers ran without those limits;
  its isolation probes still passed, but that setup is refused now (dated note on that run).
* **Least privilege** (NIST AC-6): rootless Podman needs no root daemon; build outputs keep the caller's uid.
* **Supply chain** (CWE-1357, SLSA): fully qualified, digest-pinned images; the registry host is part of the
  name, so a short-name alias or search registry can never pick another source.
* `--docker-tests` (the compose broker that holds the engine socket) is Docker-only for now and refused on
  Podman with exit 2, so an untested path never gets socket access.
* Isolation probes run unchanged on both engines.

## 4. How to use it

```bash
# Default: Docker if it answers, else Podman
deploy/volunteer/setup.sh --ollama host

# Podman (Linux: rootless as your own user; Windows/macOS: start the podman machine first)
deploy/volunteer/setup.sh --engine podman --ollama host
P2P_CONTAINER_ENGINE=podman python3 scripts/p2p.py doctor

# Release tooling on Podman (publish still needs Docker buildx)
P2P_CONTAINER_ENGINE=podman python3 scripts/release.py build
P2P_CONTAINER_ENGINE=podman python3 scripts/release_app.py build --platform linux
```

Podman needs Podman 5.0 or later (6.x needs cgroup v2) and the Docker Compose v2 binary on `PATH` or in
`~/.docker/cli-plugins/` (Podman Desktop installs it). The Podman API socket must run
(`systemctl --user start podman.socket` on Linux; `podman machine start` elsewhere).

## 5. Dependencies

| Name | Version tested | Purpose | CVE check |
|---|---|---|---|
| Podman | 5.6 (quay.io/podman/stable:v5.6, nested, cloud test machine) | engine | not scanned in this change; check `podman --version` against Red Hat advisories (RHSA) before production use |
| Docker Compose v2 | the host's `docker-compose` plugin | compose provider for `podman compose` | unchanged from the Docker setup |
| Python standard library | 3.9+ | `container_engine.py` | n/a |

No new third-party packages were added.

## 6. Limitations and known risks

* Rootful Podman is refused by the internal-network check (by design). Use rootless Podman or Docker.
* **Rootless Podman must be able to set resource limits** (added 2026-11-22). The stack's memory, CPU and process
  limits are part of its isolation (CWE-400), and rootless Podman can set them only with the `memory`, `pids` and
  `cpu` cgroup controllers delegated (cgroup v2 with systemd user delegation). Setup checks `podman info`
  (`Host.CgroupControllers`) and stops with exit 3 otherwise. Since 2026-12-12 `scripts/p2p.py` makes the same
  check before every `docker-*` command and `stack-up`, before any image is built (PC finding: `docker-p2p` built
  every image on Podman's WSL machine and then failed with `crun: open memory.max`). This rules out:
  * **Podman's WSL machine on Windows** (the default of Podman Desktop): its processes sit in a `non-systemd`
    cgroup with no controllers (`cgroupfs`, controllers `[]`); containers failed with `crun: open memory.max`
    (PC run 2026-11-22). On Windows use Docker Desktop or a Hyper-V podman machine (below).
  * cgroup v1 hosts, where rootless Podman drops the limits with only a warning.
* **Hyper-V podman machine on Windows** (W4, PC runs 2026-11-23, Podman 5.8.10, Fedora CoreOS kernel 7.2):
  * Good: rootless, cgroup v2 with systemd and the `cpu io memory pids` controllers, so the limits hold.
  * Podman 5.8 needs a full admin shell for `podman machine init/start/stop/inspect` on Hyper-V; membership of
    Hyper-V Administrators is not enough. Containers, builds and compose then run as the normal user
    (`CONTAINER_CONNECTION=<machine>`).
  * Only `C:\Users\<you>` is shared into the VM by default (9p at `/mnt/c/...`); a setup folder on another drive fails
    with `statfs /mnt/d/...: no such file or directory`. Keep the setup folder under your user folder, or create the
    machine with `-v D:\folder:/mnt/d/folder`.
  * SELinux is enforcing in the VM, and stays on. Two fixes (2026-11-23):
    * bind mounts of build-context files in `RUN --mount` are refused, so the Dockerfiles mount the APT installer
      from a one-file `scratch` stage ([os-package-pinning](../files/os-package-pinning.md));
    * a tmpfs socket volume takes the private label of the first container that mounts it, so the runner could not
      create its socket (`bind: permission denied`); every mount of the socket volumes (`sandbox_sock`, `web_sock`,
      `windows_sock`, `compose_sock`) carries `z` (shared label). Only containers that mount the volume reach it.
  * Result: setup finishes, all services healthy, both isolation probes isolated (26/26 each), memory/pids/cpu limits
    in force (PC run 4).
  * Hyper-V dynamic memory: `podman info` reported 8.3 GB once and 0.9 GB later for the same 8 GiB machine.
  * Whichever starts first holds `\\.\pipe\docker_engine`. If the machine starts first, Docker Desktop cannot start;
    stop the machine (admin) first. If Docker Desktop is already running, the machine starts anyway without the
    Docker API pipe (seen 2026-11-23 16:31Z) and both run side by side; Podman is reached through
    `CONTAINER_CONNECTION`.
  * Files shared from Windows show as mode 0666, owner `nobody`, inside containers (PC check 2026-11-23), so file
    modes do not keep one container from reading a file another should not. The stack never mounts `tls/ca` or
    `secrets/` as a folder, so this does not expose the CA key; `volunteer_stack_e2e.sh` checks only the read half
    of its `tls/` mode test there.
  * `volunteer_stack_e2e.sh --no-canary` (chat and code jobs through the gateway) passes on this machine except for
    that mode test, and fully after the fix (PC runs 2026-11-23, see test evidence).
* `--docker-tests` and `release.py publish` are Docker-only.
* TandemForge and the IDE already had Podman support; the desktop app follows the engine since W3 (2026-11-21),
  checked by unit tests and a compile check only, not yet clicked through on Podman.
* Health checks need systemd timers on Linux Podman (normal on a desktop; containers without systemd have none).
* Windows `podman machine` (WSL, Podman 5.8.10) was run on the PC on 2026-11-22: setup now gets through the
  certificates and image builds there, then stops at the resource-limit check above. macOS is not tested.
* On a podman machine the setup folder is a host drive shared into the VM without Linux modes (every file reads
  0777, chmod is refused). The folder's own host permissions protect `tls/`; the CA key is never mounted.
* Other compose stacks outside `deploy/volunteer/` (older stacks) still have healthchecks with spaces.
* Test scripts (W5): five were run on both engines in the cloud (rootful Podman 4.9.3 on cgroup v1, so not a test
  of rootless isolation or limits). `volunteer_stack_e2e.sh` ran on the PC's Hyper-V machine on 2026-11-23 (above);
  `peer-node-tls-test.sh`, `load-soak.sh` and `volunteer_compare.sh` are converted but only syntax checked.
* `sandbox-session-e2e.sh` on Docker failed 1 of 3 runs with an extra process visible right after a session closed
  (`[1, 98, 99]`); flaky, not engine related, follow-up open.

## 7. Troubleshooting

| Error | Fix |
|---|---|
| `short-name "x" did not resolve to an alias` | an unqualified image slipped in; `python3 scripts/check-dockerfile-pins.py` names it (D9) |
| `unknown mount option uid=` | the Podman overlay is missing; run through `setup.sh` (it adds `compose.podman.yml`) |
| `SyntaxError: Expected one or more names after 'import'` in a health log | a `CMD` healthcheck with spaces; write it without spaces |
| `internal network ... gives the host an address on rootful Podman` (exit 5) | run Podman rootless, or use `--engine docker` |
| `Cgroups v1 not supported` | Podman 6 needs cgroup v2; upgrade the host or use Podman 5 |
| `cannot set the stack's resource limits (cgroup controller ... is not delegated)` (exit 3) | Windows: use `--engine docker` (Docker Desktop). Linux: cgroup v2 with systemd user delegation (`loginctl enable-linger`, a user session); check `podman info --format '{{.Host.CgroupControllers}}'` lists memory, pids, cpu |
| `doesn't map UID 197609` / `chmod: Operation not permitted` on Windows | fixed 2026-11-22: update to the current setup.sh |
| `statfs /mnt/d/...: no such file or directory` (Hyper-V machine) | the drive is not shared into the VM: keep the setup under `C:\Users\<you>`, or recreate the machine with `-v` |
| `cannot open /tmp/apt-install-pinned.sh: Permission denied` | SELinux in the machine refuses a build-context bind mount: update to Dockerfiles with the `apt-installer` stage (2026-11-23). Do not disable SELinux |
| `listen unix /run/p2p-sandbox/sandbox.sock: bind: permission denied` (SELinux) | update to the compose files with `:z` on the socket volumes (2026-11-23), then `podman volume rm p2p-volunteer_sandbox_sock` and run setup again |
| `hyperv machines require admin authority` | run `podman machine start/stop` for Hyper-V machines from an admin PowerShell |
| Docker Desktop will not start while a Hyper-V podman machine runs | the machine holds `\\.\pipe\docker_engine`; stop it first (admin) |
| `podman compose` cannot connect | start the API socket (`systemctl --user start podman.socket` or `podman machine start`) |

## 8. Test evidence

* [Podman 5.6 setup runs and network test](../../HistoryTest/runs/2026-11-21_165000Z_container-engine_003c9ed/RUN.md): rootful stops at the network check
  (exit 5, as designed); rootless: all services healthy, both isolation probes isolated (23/23).
* [Unit tests](../../HistoryTest/runs/2026-11-21_173627Z_container-engine_003c9ed/RUN.md): 206 passed, 6 skipped, 1 failed (the 2 Dockerfile violations
  already on `main`, not from this change).
* [Desktop app W3](../../HistoryTest/runs/2026-11-21_174859Z_desktop_7548d96/RUN.md): core, shell (check, clippy, tests) and webview tests pass.
* [W5 unit tests](../../HistoryTest/runs/2026-11-23_031605Z_container-engine_82ee42d/RUN.md) (2026-11-23): 121 passed, 1 skipped.
* [W5 scripts on Podman and Docker](../../HistoryTest/runs/2026-11-23_031636Z_container-engine_82ee42d/RUN.md) (2026-11-23): partial; site 10/10, directory 7/7, sandbox session, shell-session 16/16 and the compose config check pass on both engines; one Docker flake.
* [PC, Hyper-V machine, runs 3-4](../../HistoryTest/runs/2026-11-23_111502Z_container-engine_8450e14/RUN.md) (2026-11-23): **pass**; setup rc 0, 4 services healthy, probes 26/26 and 26/26 isolated, limits in each container's cgroup.
* [PC, Hyper-V machine, `volunteer_stack_e2e.sh` runs 1-2](../../HistoryTest/runs/2026-11-23_163343Z_container-engine_6e67f74/RUN.md) (2026-11-23, main 6e67f743): fail; 28 pass, the old `tls/` mode test failed because shared files show as 0666 in the VM (mode probe log included).
* [PC, Hyper-V machine, `volunteer_stack_e2e.sh` run 3](../../HistoryTest/runs/2026-11-23_165600Z_container-engine_579217d/RUN.md) (2026-11-23): **pass**, 29 pass, 0 fail; setup, probes, chat and code jobs through the gateway.
* [PC, Docker Desktop, same test](../../HistoryTest/runs/2026-11-23_170023Z_container-engine_579217d/RUN.md) (2026-11-23): **pass**, 28 pass, 0 fail, with the full mode test.
* [PC, Podman WSL machine](../../HistoryTest/runs/2026-11-22_195800Z_container-engine_78d5d2e/RUN.md) (2026-11-22): verdict fail; found the uid and drive-mode problems (fixed) and the missing cgroup controllers (setup now refuses).
