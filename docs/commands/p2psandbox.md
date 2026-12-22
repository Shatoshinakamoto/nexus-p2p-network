# `p2psandbox`

The sandbox runner ([features/sandbox-runner.md](../features/sandbox-runner.md)). It runs as PID 1 of its own
locked-down container (`deploy/Dockerfile.sandbox`) and serves gateway-signed `run_job` commands, forwarded by a Go
node, on a Unix socket. Source: `P2P-AI-Nodes/Go/cmd/p2psandbox/main.go` (Linux). A Windows build, `p2psandbox.exe`,
runs inside the "with Windows" release's VM and serves a TCP port instead; see [Windows](#windows-p2psandboxexe) below
(`main_windows.go`).

## Synopsis

```
p2psandbox [--check] [--version]
p2psandbox --install-packs [--packs NAME[,NAME...]]
```

**Privileges:** a dedicated non-root UID (the image uses 10002, group 10001). It refuses to run as root. It needs no
Linux capability and no network; run it with `network_mode: none`, `cap_drop: [ALL]`, `no-new-privileges`, a read-only
root filesystem, Docker's default seccomp profile and cgroup limits, as `deploy/compose.yml`'s `sandbox` service does.

## Flags

| Flag | Argument | Default | What it does |
|---|---|---|---|
| `--check` | none | off | Runs every start-up check (OS, UID, PID 1, network, configuration, job confinement, platform probe), prints the info record (`version`, `network`, `confinement`, `landlock_abi`, `limits`, `features`, `platform`) as JSON and exits 0, without opening the socket. Use it to see what the gateway will be told |
| `--version` | none | off | Prints `p2psandbox <version>` and exits 0 |
| `--install-packs` | none | off | Downloads the toolchain packs pinned in this build for this computer into `P2P_SANDBOX_PACKS_DIR`, checks each archive's SHA-256 against the pin before unpacking, records them in `packs.lock.json`, prints `<name> <version> <folder>` per pack and exits (0 ok, 1 install failed, 2 bad settings or root). Needs the network (HTTPS to `nodejs.org` / `www.python.org` only); the runner itself never does. Refuses root ([../features/toolchain-packs.md](../features/toolchain-packs.md)) |
| `--packs` | `NAME[,NAME...]` (`[a-z][a-z0-9-]{0,31}`, at most 16) | all packs for this OS and CPU | With `--install-packs`: which packs to install. An unknown name exits 1 |

There are no other flags. Unknown flags exit 2.

## Environment variables

| Variable | Required | Allowed values | Default | Meaning and security impact |
|---|---|---|---|---|
| `P2P_SANDBOX_GATEWAY_ID` | yes | `[A-Za-z0-9._-]{1,64}` | none | The gateway's `GATEWAY_ID`. Envelopes for any other gateway are refused |
| `P2P_SANDBOX_GATEWAY_PUBKEY_FILE` | yes | file with 64 hex characters | none | The gateway's node-command public key (the same file the node uses, `gateway_public_key_hex`). Public information, mount read-only |
| `P2P_SANDBOX_SOCKET` | no | absolute path | `/run/p2p-sandbox/sandbox.sock` | Where the socket is created, mode 0660 (owner and group only). A stale socket file there is replaced at start |
| `P2P_SANDBOX_WORK_DIR` | no | existing directory | `/work` | Root of the per-job workspaces. Use a tmpfs with `nosuid,nodev` and a size limit |
| `P2P_SANDBOX_COPY_KIND` | no | empty or `universal` | empty | `universal` marks the universal sandbox container (ADR-035 U2): info reports `copy_kind: "universal"` and the Go gateway places only universal project copies on this runner, and no other copy. Any other value stops the runner at start (exit 2). Security: changes placement only; the runner's hardening is the same |
| `P2P_SANDBOX_PLATFORM` | no | `auto`, `off` or an absolute path | `auto` | Capability record v1 of the runner image. `auto` runs `/app/probe-platform.sh` ([probe-platform.md](probe-platform.md)) with a 30 s limit; a path reads an operator file (at most 16384 bytes, version 1). The gateway matches `requirements` against it |
| `P2P_SANDBOX_IMAGE_TAG` | no | text | empty | Passed to the probe as the image tag in the record |
| `P2P_SANDBOX_IMAGE_DIGEST` | no | `sha256:` + 64 lower-case hex | empty | Passed to the probe as the image digest in the record (anything else is not passed). Lets a gateway with the release's signed toolchain manifest check the record ([../features/toolchain-manifests.md](../features/toolchain-manifests.md)) |
| `P2P_SANDBOX_MAX_WALL_S` | no | 1-3600 | 600 | Longest job and longest step, in seconds |
| `P2P_SANDBOX_MAX_OUTPUT_BYTES` | no | 1024-1048576 | 131072 | Bytes of stdout and of stderr kept per step (the rest is counted, `truncated: true`) |
| `P2P_SANDBOX_MAX_FILES_BYTES` | no | 0-67108864 | 8388608 | Decoded input bytes per job (also bounds decompression) |
| `P2P_SANDBOX_MAX_ARTIFACT_BYTES` | no | 0-67108864 | 8388608 | Content bytes in the output ZIP. Keep it under the gateway's `GATEWAY_RUN_MAX_RESULT_BYTES` |
| `P2P_SANDBOX_MAX_WORKSPACE_FILES` | no | 0-65536 | 4096 | Files in one project-copy snapshot (`run_job.workspace`, the gateway's sandbox workspace tools). `0` turns snapshots off: such jobs are refused and the gateway does not offer the tools for this peer. Higher values make the runner accept larger request bodies |
| `P2P_SANDBOX_MAX_WORKSPACE_BYTES` | no | 0-268435456 | 33554432 | Decoded bytes of one snapshot. `0` turns snapshots off. Keep it well under the `/work` tmpfs size (512 MiB in `deploy/compose.yml`), since the steps also write there |
| `P2P_SANDBOX_MAX_SESSION_S` | no | 0-3600 | 1800 | Longest process session (`session_open.wall_s`, [../features/sandbox-sessions.md](../features/sandbox-sessions.md)). A session holds the runner while it is open, so no job runs beside it. `0` turns sessions off: every `session_open` is refused and info does not list `sessions_v1` |
| `P2P_SANDBOX_MAX_PROCS` | no | 16-65536 | 256 | `RLIMIT_NPROC` for the runner's UID (counted per UID per host) |
| `P2P_SANDBOX_MAX_OPEN_FILES` | no | 64-65536 | 1024 | `RLIMIT_NOFILE` |
| `P2P_SANDBOX_MAX_FILE_BYTES` | no | 1048576-17179869184 | 268435456 | `RLIMIT_FSIZE`: largest file a job may write |
| `P2P_SANDBOX_CONFINE` | no | `auto`, `require`, `off` | `auto` | Landlock job confinement ([../features/sandbox-runner.md](../features/sandbox-runner.md#job-confinement)): jobs may write only inside their workspace. `auto` turns it on when the kernel supports it (Linux 5.13+ with Landlock enabled) and logs a warning otherwise; `require` refuses to start (exit 2) without it, the secure choice when every host supports it; `off` runs jobs unconfined (**not recommended**: a job can then replace the runner's socket or leave files for a later job). The runner checks the helper end to end at start-up |
| `P2P_SANDBOX_ALLOW_NETWORK` | no | `0`, `1` | `0` | **Dangerous.** `1` lets the runner start when its namespace has a network interface. It then reports `network: "present"` and gateways send it no jobs. **INSECURE, DEV ONLY** |
| `P2P_SANDBOX_REQUIRE_PID1` | no | `0`, `1` | `1` (`0` with `linux-native`) | `0` only for tests outside a container. Not PID 1 means leftover job processes cannot be killed after each job |
| `P2P_SANDBOX_ALLOW_CONTAINER_ROOT` | no | `0`, `1` | `0` | Lab ([../features/offline-security-lab.md](../features/offline-security-lab.md)), **ARTEX image only.** `1` permits running as **container**-root, but only when `/proc/self/uid_map` shows uid 0 is remapped by a user namespace to a non-zero host uid (so it is **not** real host root); otherwise the runner still refuses (fail closed). ARTEX needs container-root to drop its own agents to a separate user. The native image never sets this. **Never run the container as real root** |
| `P2P_SANDBOX_BACKEND` | no | `container`, `linux-native`, `codex-linux` | `container` | How steps are isolated. `codex-linux` (ADR-039 M11, [../features/codex-linux-sandbox.md](../features/codex-linux-sandbox.md)) works like `linux-native` but every step runs through `p2p-codexbox-linux exec` (OpenAI Codex's sandbox: system bubblewrap, seccomp, no_new_privs) and the record says `backend: "codex-linux"`. `linux-native` (built-in native sandbox, ADR-057, [../features/native-sandbox.md](../features/native-sandbox.md)): no container; every step runs through `p2p-nativebox exec` (Landlock, seccomp, namespaces, rlimits). The network-interface check is replaced by the helper's start-up probe (fail closed), the runner becomes a child subreaper, `P2P_SANDBOX_PLATFORM=auto` reports `os.family: linux` and the CPU only (image name `p2p-sandbox-native`), and the record says `isolation: "host-os"`, `backend: "linux-native"`, so gateways send code only with `GATEWAY_ACCEPT_HOST_RUNNERS`. Not with `P2P_SANDBOX_COPY_KIND=universal`. Anything else exits 2 |
| `P2P_SANDBOX_NATIVEBOX` | with `linux-native` | absolute path named `p2p-nativebox` | none | The helper. Must be a regular file not writable by group or others (CWE-426, CWE-732), else exit 2 |
| `P2P_SANDBOX_CODEXBOX` | with `codex-linux` | absolute path named `p2p-codexbox-linux` | none | The Codex helper ([p2p-codexbox-linux.md](p2p-codexbox-linux.md)). Same file rules as `P2P_SANDBOX_NATIVEBOX`; its start-up probe must pass, else exit 2 |
| `P2P_SANDBOX_CODEX_BWRAP_UNFIXED` | no | `refuse`, `accept` | `refuse` | `codex-linux` only. `accept` lets the helper use a system bubblewrap older than 0.12.0, for distributions that backported the CVE-2026-87766 fix (the helper cannot check a backport; the probe reports `accepted_unfixed`). **SECURITY-WARNING:** only set it when your distribution's advisory says the package is fixed |
| `P2P_SANDBOX_CODEX_CLI` | no | absolute path of a program named `codex` | unset | `codex-linux` only, opt-in (ADR-039 O10 B): run Codex's sandbox stage from your installed Codex CLI ("your Codex install (not pinned)") instead of the pinned helper. The helper re-checks it every step (owner, mode, tested version range 0.177.x, no bundled bubblewrap beside it) and uses the pinned stage when it fails; the runner logs a warning at start-up then. See [codex-linux-sandbox.md §4a](../features/codex-linux-sandbox.md) |
| `P2P_SANDBOX_READ_ROOTS` | no | up to 31 absolute paths (not `/`) separated by `:` | `/usr:/bin:/sbin:/lib:/lib64:/lib32:/opt`, the dynamic-linker, TLS, user/group, time and host files under `/etc`, `/proc`, `/sys/devices/system/cpu` | `linux-native`: what a step may read and execute besides its workspace. Every root widens what job code can read; never add `$HOME` |
| `P2P_SANDBOX_PACKS_DIR` | no | absolute, clean path without `:` | empty (no packs) | `linux-native`: folder of toolchain packs (`--install-packs` fills it). The folder becomes one more read-only root (counted in the 31) and each installed pack's bin folder goes in front of the jobs' `PATH`; the record's `toolchains` lists them. Only packs whose lock entry matches this build's pins are used; the folder must be a real folder not writable by group or others, else exit 2 (CWE-426, CWE-732). Jobs can read it, never write it |
| `P2P_SANDBOX_MAX_JOB_MEMORY_MB` | no | 0-1048576 | 4096 | `linux-native`: `RLIMIT_AS` per job process in MiB (`0` = inherit). Per process, not per tree (no cgroups) |

## Socket API

| Request | Answer |
|---|---|
| `GET /v1/sandbox/info` | `{version, network: "none"\|"present", confinement: "landlock"\|"none", landlock_abi, limits: {max_wall_s, max_step_s, max_steps, max_output_bytes, max_files, max_files_bytes, max_artifact_bytes, max_artifact_files, max_workspace_files, max_workspace_bytes, max_session_s}, features: ["inputs_v1", "workspace_v1", "sessions_v1"], platform}` (`sessions_v1` only when `P2P_SANDBOX_MAX_SESSION_S` is above 0) |
| `POST /v1/sandbox/run` `{"envelope": SignedEnvelope, "input_data"?: [base64, ...], "workspace_files"?: [{path, data}, ...]}` | `200 {ok: true, evidence, artifact_zip_b64?}` (`evidence.workspace: {workspace_id, files, bytes, manifest_sha256}` for a job with a snapshot); `400 invalid_argument` (the message names the field; also when `input_data` does not match the signed `inputs` in count, order, size or SHA-256, or is sent for a job without inputs; when `workspace_files` is missing for a signed `workspace`, sent without one, over its signed or configured bounds, or has a bad, repeated or colliding path); `403 unauthenticated\|permission_denied\|expired\|replay` (the envelope was refused); `429 resource_exhausted` (a job is running) |
| `POST /v1/sandbox/cancel` `{"envelope": SignedEnvelope of a cancel_run}` | `200 {ok: true, cancelled: true}` (the job with that id was running and is being stopped; its own answer has `status: "cancelled"`) or `{ok: true, cancelled: false}` (no such job is running; the id is remembered for 2 minutes so the job does not start later); `400 invalid_argument` (not a `cancel_run`, or a bad `job_id`); `403` as for `/run`. Body at most 64 KiB |
| `POST /v1/sandbox/session/open` `{"envelope": SignedEnvelope of a session_open, "input_data"?, "workspace_files"?}` | `200 {ok: true, session: {session_id, started_at, expires_in_s, idle_s, idle_left_s, procs, workspace, limits}}`; `400 invalid_argument` (as for `/run`, plus steps or collect in a session, or sessions off); `403` as for `/run`; `409 aborted` (a `cancel_run` for that id came first); `429 resource_exhausted` (a job or a session is running) |
| `POST /v1/sandbox/session/op` `{"envelope": SignedEnvelope of a session_op}` | `200 {ok: true, result}` for `op` = `start` (`{proc}`), `read` (`{proc, data, offset, next_offset, dropped_bytes, eof}`), `write` (`{written, stdin_full, stdin_open}`), `stop` (`{proc}`), `list` (`{session, procs}`), `close` (`{closed: true, procs}`); `400 invalid_argument` or `failed_precondition` (bad field, command not found, cwd not a directory); `404 not_found` (no such session or process; `the session ended (closed\|idle\|wall\|cancelled)`); `409 failed_precondition` (stdin closed, the process does not read it, the session is ending); `429 resource_exhausted` (3 processes running, or 16 started); `403` as for `/run` |

The body is bounded before it is parsed. Error messages are fixed texts that never echo input.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Clean stop (SIGTERM or SIGINT), `--check` passed, or `--version` |
| 1 | Runtime failure of the socket server |
| 2 | Invalid configuration or an unsafe environment: not Linux, root, not PID 1, a network interface, a bad variable, a missing key file, a failed operator platform file |
| 3 | A job replaced the runner's socket. The runner answered the job, then stopped so the container restarts clean |

## Output

Log lines on stderr, UTC timestamps: start-up refusals, `serving on <socket>`, and one line per job with its job id,
status, duration and step count (`refused: <code>` for a job that could not run). Never argv, environment, file content
or output.

## Security

- Refuses root (CWE-250) and refuses to start with a network interface other than `lo` (NIST SC-7).
- Verifies every envelope itself: gateway id, TTL, clock skew, Ed25519 signature, its own replay cache (CWE-345,
  CWE-294). Only `run_job` is accepted.
- Applies `RLIMIT_CORE=0`, `NOFILE`, `FSIZE`, `NPROC`, `PR_SET_NO_NEW_PRIVS` and `PR_SET_DUMPABLE=0` before serving;
  every job process inherits them (CWE-400, CWE-200).
- One job at a time. After each job, as PID 1, kills and reaps every other process, then checks the socket inode.
- Never runs a shell for a step; builds the job environment from scratch (CWE-78, CWE-526, CWE-427).
- A job's variables reach its command only, never the programs that start it: between the runner and its own helper modes
  they carry the prefix `P2PJOB_` (CWE-15, CWE-454; since 2026-12-22,
  [features/sandbox-runner.md](../features/sandbox-runner.md#job-environment)).

## Examples

```sh
# What will the gateway be told about this runner?
docker compose -f deploy/compose.yml --env-file deploy/.env --profile sandbox run --rm sandbox --check

# Version only
docker run --rm --network none p2p-ai/sandbox:dev --version

# Allow longer jobs (the gateway's wall_s limit is 3600)
P2P_SANDBOX_MAX_WALL_S=1800

# INSECURE, DEV ONLY: start in a container that has a network (the gateway will send it no jobs)
P2P_SANDBOX_ALLOW_NETWORK=1
```

## Verification

```sh
cd P2P-AI-Nodes/Go && go test -race ./internal/sandbox/ ./internal/node/
```

`internal/sandbox/sandbox_test.go` covers hostile job specs, evidence and artifacts, the clean environment, the
process-group kill at a timeout, output caps, symlink escapes during collection, artifact limits, envelope checks
(replay, foreign key, foreign gateway id, tampered payload, other command types), one job at a time, the info record
and the socket-replacement stop.

## Windows (`p2psandbox.exe`)

The same runner built for Windows (`GOOS=windows`), for the Windows 11 VM of the "with Windows" release
([../features/volunteer-windows-vm.md](../features/volunteer-windows-vm.md)). Same flags, same job format, same
envelope checks and evidence; how jobs are bounded is described in
[../features/sandbox-runner.md](../features/sandbox-runner.md#windows-runner). Source:
`P2P-AI-Nodes/Go/cmd/p2psandbox/main_windows.go`, `internal/sandbox/sys_windows.go`, `confine_windows.go`.

```
p2psandbox.exe [--check] [--version] [--env-file PATH]
p2psandbox.exe [--env-file PATH] --install-packs [--packs NAME[,NAME...]]
```

`--check`, `--version`, `--install-packs` and `--packs` work as on Linux (`--install-packs` refuses an elevated
token). `--env-file PATH` (Windows only) reads the settings below from a file
before anything else: one `P2P_SANDBOX_NAME=value` per line, blank lines and `#` comments allowed, at most 64
settings, 16 KiB, 4096 bytes per value, printable text only; any other name, a repeated name or a malformed line
exits 2 and names the line number, never its content. The file's values replace the environment's. The VM's
scheduled task needs it, because a task can start a program but cannot set its environment; the VM's boot task
writes `C:\p2p\config\runner.env`, which the runner account can read but not change.

**Privileges:** a dedicated standard (non-administrator) Windows account. It refuses an elevated token and the service
accounts SYSTEM, LOCAL SERVICE and NETWORK SERVICE (exit 2), because a job runs with the runner's account. It needs no
privilege: lowering a job's integrity level and creating job objects are allowed to every account.

**Start-up checks, in order** (each failure exits 2): not elevated and not a service account; Windows Firewall on with
outbound connections blocked in the Domain, Private and Public profiles, and no enabled outbound allow rule in the local
store or group policy except the DHCP client's (`CoreNet-DHCP-Out`), because a rule that lets a program out (a
browser, a tool) lets a job that starts that program out too (`Get-NetFirewallProfile` and `Get-NetFirewallRule`, run
from `%SystemRoot%` with a 30 s limit); the configuration below; the job helper run once end to end (a job object, a
low-integrity start and a low-labelled folder under the work root). Then, before it serves, it ends what an earlier
run left behind (with `P2P_SANDBOX_KILL_ALL=1` every other process of its account, then every `job-*`, `session-*`
and `check-*` folder in the work root), and takes `PROCESS_TERMINATE` out of its own process's access list, so a job
cannot end it (SYSTEM and Administrators still can).

### Environment variables (Windows)

| Variable | Required | Allowed values | Default | Meaning and security impact |
|---|---|---|---|---|
| `P2P_SANDBOX_GATEWAY_ID` | yes | `[A-Za-z0-9._-]{1,64}` | none | As on Linux |
| `P2P_SANDBOX_GATEWAY_PUBKEY_FILE` | yes | file with 64 hex characters | none | As on Linux. Public information |
| `P2P_SANDBOX_LISTEN` | no | dotted IPv4 address and a port 1024-65535 | `127.0.0.1:7400` | The TCP listener (IPv4 only). The port carries no secret: a request without the gateway's signature does nothing. In the VM it is the VM's own address, reachable only from the Windows network's bridge (next slice). Never put it on a LAN address without a firewall rule that names the port and the one remote address allowed |
| `P2P_SANDBOX_WORK_DIR` | no | absolute drive-letter folder, `[A-Za-z0-9 ()._\-]` | `C:\p2p\work` | Root of the per-job workspaces. Created if missing; give only the runner account access to it |
| `P2P_SANDBOX_PATH` | no | 1-16 absolute drive-letter folders separated by `;` | `C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0` | The jobs' `PATH`. No `%` variables, quotes or empty entries (CWE-426). Add toolchain folders such as `C:\Python313`. Only `.exe` and `.com` files are started; run a batch file with `cmd.exe /c` |
| `P2P_SANDBOX_PLATFORM` | no | `auto`, `off` or an absolute path | `auto` | `auto` reports `os.family: windows`, the CPU (`os.arch`) and the image name `p2p-sandbox-windows`; a path reads the operator's full record (toolchains), as on Linux |
| `P2P_SANDBOX_MAX_WALL_S`, `_MAX_OUTPUT_BYTES`, `_MAX_FILES_BYTES`, `_MAX_ARTIFACT_BYTES`, `_MAX_WORKSPACE_FILES`, `_MAX_WORKSPACE_BYTES`, `_MAX_SESSION_S` | no | as on Linux | as on Linux | As on Linux |
| `P2P_SANDBOX_MAX_PROCS` | no | 16-65536 | 256 | Processes one step's job object may hold (the helper is counted on top). A process bomb stops there |
| `P2P_SANDBOX_MAX_JOB_MEMORY_MB` | no | 0-1048576 | 4096 | Committed memory of one step's whole process tree, in MiB. `0` = no limit (not recommended). Keep it under the VM's RAM |
| `P2P_SANDBOX_KILL_ALL` | no | `0`, `1` | `0` | **Only on a dedicated account.** `1`: after each job and session, end every other process of the runner's account and empty its low-integrity stores (`AppData\LocalLow`, `AppData\Local\Temp\Low`, `HKCU\Software\AppDataLow`), so nothing a job started outside its job object or left there reaches the next job. On a desktop account it would end the user's own programs. The VM's runner account sets `1` |
| `P2P_SANDBOX_CONFINE` | no | `auto`, `require` | `auto` | Jobs always run in a job object at low integrity on Windows; `off` is refused (exit 2) |
| `P2P_SANDBOX_ALLOW_NETWORK` | no | `0`, `1` | `0` | **Dangerous.** `1` lets the runner start when the firewall check fails. It then reports `network: "present"` and gateways send it no jobs. **INSECURE, DEV ONLY** |
| `P2P_SANDBOX_BACKEND` | no | `vm`, `codex-elevated`, `windows-mxc` | `vm` | How steps are isolated (ADR-036). `vm`: the low-integrity job helper behind the VM's firewall; the record reports `isolation: "container"`, `backend: "vm"`. `codex-elevated` (a Windows desktop): every step runs through `p2p-winbox-codex.exe` as Codex's offline sandbox account, whose network Codex's firewall and WFP rules block; the firewall check of the runner's own account is replaced by a start-up probe (setup complete, `whoami` runs as another account, a write into a sibling folder of the work root fails, a loopback connection fails), the record reports `isolation: "host-os"`, `backend: "codex-elevated"`, so gateways send code only with `GATEWAY_ACCEPT_HOST_RUNNERS`. Only `.exe` programs run. The runner needs its own `LOCALAPPDATA` and `USERPROFILE` (absolute paths, else exit 2): every step's helper call gets them, because a step's environment points both into the job's workspace while the helper keeps its setup under `LOCALAPPDATA` and the Codex library treats `USERPROFILE` as the protected profile. `codex-restricted` is not offered (it limits neither reads nor network). Anything else exits 2 ([features/codex-windows-sandbox.md](../features/codex-windows-sandbox.md)) |
| `P2P_SANDBOX_NATIVEBOX` | with `windows-mxc` | absolute drive path named `p2p-nativebox.exe` | none | `windows-mxc` (built-in native sandbox, ADR-057, Windows 11): every step runs through `p2p-nativebox.exe run` in a Microsoft MXC ProcessContainer (deny-all network, file allow-lists). The start-up proof checks `p2p-nativebox check`, that a sibling secret cannot be read or written and that a loopback connection fails; the record reports `isolation: "host-os"`, `backend: "windows-mxc"`, `confinement: "windows-mxc"` ([../features/native-sandbox.md](../features/native-sandbox.md)) |
| `P2P_SANDBOX_CODEX_HELPER` | with `codex-elevated` | absolute drive-letter path of a file named `p2p-winbox-codex.exe` | none | The helper program; `codex-command-runner.exe` and `codex-windows-sandbox-setup.exe` must sit beside it. Run `p2p-winbox-codex.exe --setup` once first ([commands/p2p-winbox-codex.md](p2p-winbox-codex.md)). Cannot be combined with `P2P_SANDBOX_KILL_ALL=1` (exit 2: on a desktop it would end the user's programs) |
| `P2P_SANDBOX_PACKS_DIR` | no | absolute, clean path without `;` | empty (no packs) | Desktop backends (`codex-elevated`, `windows-mxc`) only, else exit 2: each installed pack's folder goes in front of the jobs' `PATH`, and the backends make every `PATH` folder a read-only root. `P2P_SANDBOX_PATH` plus the packs may hold at most 15 folders (the helper's read-root limit), else exit 2. With `P2P_SANDBOX_PLATFORM=auto` the record lists the packs as `toolchains`. Same pin and folder checks as on Linux |
| `P2P_SANDBOX_LOG_FILE` | no | absolute drive-letter path ending in `.log` | empty (stderr) | Where the log and the start-up refusals go, appended; a file over 8 MiB is moved to `<name>.1` at start. A scheduled task has no console, so the VM sets `C:\p2p\log\runner.log`. Lines carry ids and codes, never job content. With `codex-elevated` and `windows-mxc` the helper program's own message about a step is written here too (at most 2 KiB, one quoted line, cut before the step's command); it can name local folders and the account, so treat the file as private. Without this setting that message is dropped |

`P2P_SANDBOX_SOCKET`, `_IMAGE_TAG`, `_IMAGE_DIGEST`, `_MAX_OPEN_FILES`, `_MAX_FILE_BYTES` and `_REQUIRE_PID1` are Linux
only and are ignored on Windows (the VM's disk size bounds what a job writes).

### Exit codes (Windows)

| Code | Meaning |
|---|---|
| 0 | Clean stop (Ctrl+C), `--check` passed, or `--version` |
| 1 | Runtime failure of the server, or the port could not be opened |
| 2 | Invalid configuration or an unsafe environment: elevated, a service account, the firewall lets jobs out, a bad variable, a missing key file, the job helper self check failed |

The job helper itself exits 126 when the job object or the low-integrity token cannot be set up (the command did not
run) and 127 when the command cannot be started; a step then reports that exit code.

### Info record

`GET /v1/sandbox/info` answers as on Linux, with `confinement: "job_object"` and `landlock_abi: 0`, plus (since
2026-11-30, ADR-036) `isolation: "container"`, `backend: "vm"`, `backends: ["vm"]`. With
`P2P_SANDBOX_BACKEND=codex-elevated` it reports `confinement: "codex-elevated"`, `isolation: "host-os"`,
`backend: "codex-elevated"`, `backends: ["codex-elevated"]`. The Linux record carries none of the three.

With the Codex backend a step that is not an `.exe` exits 127, and a step the helper refused or could not run exits
126 (its stable reason code is in the runner's log); a step that hit the helper's time limit exits 124.

### Examples (Windows)

```powershell
# What will the gateway be told? (as the runner account, in the VM)
$env:P2P_SANDBOX_GATEWAY_ID = "gw-1"; $env:P2P_SANDBOX_GATEWAY_PUBKEY_FILE = "C:\p2p\gateway.pub"
C:\p2p\p2psandbox.exe --check

# The VM's runner: its own address, toolchains on PATH, dedicated account
$env:P2P_SANDBOX_LISTEN = "<vm-address>:7400"; $env:P2P_SANDBOX_PATH = "C:\Windows\System32;C:\Windows;C:\Python313"
$env:P2P_SANDBOX_KILL_ALL = "1"
C:\p2p\p2psandbox.exe

# INSECURE, DEV ONLY: try it on a desktop whose firewall allows outbound connections (no jobs will be sent)
$env:P2P_SANDBOX_ALLOW_NETWORK = "1"
```

### Verification (Windows)

```powershell
cd P2P-AI-Nodes\Go
go test ./internal/sandbox/ ./cmd/p2psandbox/        # on Windows, as a standard account
go vet ./...
```

`internal/sandbox/sys_windows_test.go` covers the job structures' sizes, the helper's fail-closed exits, a step at low
integrity that writes its workspace but not outside it or the work root (and the unconfined control that can), a step
that cannot open the runner or the helper for memory, handle, thread or suspend access, a left-behind process that
dies with its step (and the unconfined control that lives), the process and memory limits, `.exe`-only PATH lookup,
junctions refused by `safeJoin` and `collect`, environment names compared without case, and the firewall check's
parser. `TestKillAllReapsAndClearsLowStores` ends every process of the account, so it runs only with
`P2P_SANDBOX_TEST_KILLALL=1`, on a dedicated account, from the compiled test binary (not `go test`). The cloud only
builds them: `GOOS=windows go vet ./cmd/p2psandbox/ ./internal/sandbox/ && GOOS=windows go test -c ./internal/sandbox/`.

