# Sandbox runner and `POST /v1/runs`

**Status:** implemented 2026-11-08 (platform roadmap phase 3; design in [platform-roadmap.md](../platform-roadmap.md) section 4).
Go gateway, all five nodes (Python, TypeScript, Rust and C++ since 2026-11-11) and the `p2psandbox` runner. Off by default on every side. The
other node languages refuse `run_job` (see Limitations).

## 1. Overview

Until now a peer could only run a model. With the sandbox runner, a client can also ask a peer to **run code**: a list
of commands with input files, for example "run the tests of this project with Python 3.13". The answer is the full
evidence of what happened (every command, exit code, output and timing) plus a ZIP of the files the job produced.

Code never runs in the gateway or in the node. It runs in a separate container, `p2psandbox`, that has no network, a
read-only root filesystem, no Linux capabilities, a non-root user and cgroup limits. The runner checks the gateway's
signature on every job itself, so even a compromised node cannot make it run anything the gateway did not sign.

```json
POST /v1/runs
{"files": [{"name": "main.py", "gzip_b64": "<gzip, base64>", "sha256": "<of the uncompressed bytes>"}],
 "steps": [{"argv": ["python3", "main.py"], "timeout_s": 60}],
 "collect": ["out"],
 "wall_s": 120,
 "requirements": {"languages": ["python>=3.12"]}}
```

## 2. How it works

```mermaid
sequenceDiagram
  participant C as API client
  participant G as Go gateway (runs.go)
  participant N as Go node (sandbox_client.go)
  participant R as p2psandbox (separate container, no network)
  C->>G: POST /v1/runs {steps, files, collect, wall_s, requirements}
  G->>G: auth (GATEWAY_EXEC), strict validation, concurrency slots
  G->>G: pick an approved peer whose sandbox record is network "none", fits the limits and meets requirements
  G->>N: signed run_job envelope (next heartbeat)
  N->>N: verify envelope, mode and origin policy, one job at a time
  N->>R: POST /v1/sandbox/run {"envelope": unchanged} over the Unix socket
  R->>R: verify the gateway signature again (own replay cache), validate the job
  R->>R: fresh workspace, write files, run each step (no shell), collect outputs, zip
  R->>R: kill every leftover process, check the socket was not replaced
  R-->>N: {ok, evidence, artifact_zip_b64}
  N-->>G: command_result {ok, result: {evidence, artifact_zip_b64}}
  G->>G: rebuild the evidence from allow-listed fields, check job id, size and SHA-256
  G->>G: store the archive in the artifact registry (owner = the caller's key)
  G-->>C: {object: "run", status, evidence, artifact: {id, download_path, ...}}
  Note over C,R: If the client leaves, the wait times out or the peer goes offline
  G->>N: signed cancel_run {job_id} (or the queued run_job is withdrawn)
  N->>R: POST /v1/sandbox/cancel {"envelope": unchanged}
  R->>R: verify again, stop the job with that id (status "cancelled")
```

### Components

| Component | File | Role |
|---|---|---|
| Runner | `P2P-AI-Nodes/Go/internal/sandbox/{spec,runner,server,sys_linux}.go` | Validates the job, runs it, collects evidence, serves the socket API |
| Runner command | `P2P-AI-Nodes/Go/cmd/p2psandbox/main.go` | Start-up checks (not root, PID 1, no network), hardening, socket ([commands/p2psandbox.md](../commands/p2psandbox.md)) |
| Node forwarding | `P2P-AI-Nodes/Go/internal/node/sandbox_client.go` | `sandbox_socket` config (or `sandbox_addr`, loopback TCP to a Windows runner on the same computer, Go node only), policy, forwards the envelope, advertises the runner in capabilities |
| Gateway route | `P2P-AI-Gateways/Go/internal/gateway/runs.go` | `POST /v1/runs`, peer choice, result validation, artifact storage |
| Image | `deploy/Dockerfile.sandbox` | Pinned base images, UID 10002, runner as PID 1 |
| Compose service | `deploy/compose.yml` service `sandbox` (profile `sandbox`) | The container settings the isolation depends on ([configuration/deploy-compose.md](../configuration/deploy-compose.md)) |

### Job steps

1. **Workspace.** A new directory under `/work` (a tmpfs) with mode 0700 and a private `.tmp` for `TMPDIR`.
2. **Files.** Each input file is base64-decoded and gunzipped with a size bound (a gzip bomb stops at the limit), its
   SHA-256 must match the signed value, and it is written with `O_EXCL|O_NOFOLLOW` under a clean relative path.
3. **Steps.** `argv[0]` is looked up on a fixed `PATH` and started directly (no shell). The environment is built from
   scratch: `PATH`, `HOME` and `TMPDIR` set by the runner, plus the job's `env` (no `LD_*`, no reserved names; see
   [Job environment](#job-environment)). Each
   step has its own timeout and its own process group; at the timeout the whole group is killed. Output is kept up to
   128 KiB per stream (`truncated` says when it was cut). With `stop_on_failure` (default true) the first failing step
   ends the job.
4. **Clean-up.** After the last step the runner, as PID 1, kills every other process in the container and reaps them,
   so nothing from one job survives into the next.
5. **Collect.** Paths in `collect` are walked without following symlinks; only regular files go into the ZIP, up to
   8 MiB and 1024 files. Symlinks, devices and anything over the limits are counted in `skipped`.
6. **Evidence.** `{job_id, runner_version, status: succeeded|failed|timed_out|cancelled, started_at, duration_ms, steps[...],
   artifact?}`; each step has `argv, cwd, exit_code, signal, timed_out, start_error, duration_ms, stdout, stderr,
   stdout_bytes, stderr_bytes, truncated`.

### Job environment

A job chooses its own variables, and they are meant for its command only. Between the runner and the command stand one or
two programs of ours, which are not confined yet when they start: the runner's own helper mode (it sets up the confinement)
and, for the backends with a helper program, `p2p-winbox-codex` or `p2p-nativebox`. Since 2026-12-22 no variable of a job
can act as a setting of these programs, their language runtimes or their libraries (CWE-15, CWE-454):

```mermaid
flowchart LR
  J[job env<br/>signed, untrusted] --> R[runner]
  R -- "job's names under the prefix P2PJOB_" --> M[runner's helper mode]
  M -- "names restored" --> C[command]
  M -- "allow-list of the runner's own names" --> H[helper program<br/>Windows backends]
  M -- "job's names as data in the request" --> H
  H --> C
```

| Where | What it gets |
|---|---|
| The runner's helper mode (Linux with Landlock, all Windows backends) | The names that the runner itself sets for every job, and every other name with `P2PJOB_` in front. The helper mode takes the prefix off again only to start the command. A line that has neither form is dropped |
| `p2p-winbox-codex`, `p2p-nativebox` on Windows | An allow-list: `PATH`, `SystemRoot`, `windir`, `ComSpec`, `PATHEXT` from the runner, `TEMP`, `TMP`, `LOCALAPPDATA` and `USERPROFILE` of the runner's account. Nothing of the job, and no folder that a job can write. The working folder is the program's own |
| The request to these two | The job's variables as data, without the names that Windows uses to find programs and without the families `CODEX_...`, `SBX_...` and `..._PROXY` ([commands/p2p-winbox-codex.md](../commands/p2p-winbox-codex.md)) |
| `p2p-nativebox` and `p2p-codexbox-linux` on Linux | The command's environment, because they turn into the command and hand it on. Names that start with `GLIBC_` are left out: they tune the C library of a program that is not confined yet. A command that needs one can be started through `env` |
| The command | Exactly what the runner built: the fixed names and the job's own. With a helper program: what is in the rows above, and on Windows also the system's own variables |

What a helper program says on stderr goes to the runner's log file (`P2P_SANDBOX_LOG_FILE`), not into the job's result,
because it can name folders and the account of the computer (CWE-209). The step's command is cut out of it first (CWE-532).
Without a log file the text is dropped; the result always has the stable reason code.

Code: `internal/sandbox/jobenv.go`, tests in `jobenv_test.go`, `confine_test.go` and `codex_windows_test.go`.

### Cancel

The gateway stops a job it no longer waits for: the client closed the request (499), the wait passed `wall_s` + 60 s
(504), the peer went offline (502), or a probe job timed out or was dropped ([probe-jobs.md](probe-jobs.md)).

- If the signed `run_job` is still in the peer's queue, the gateway removes it, so it is never delivered.
- Otherwise it queues a signed `cancel_run {job_id}`. The node passes the envelope unchanged to
  `POST /v1/sandbox/cancel`; the runner verifies it (signature, replay cache) and stops the job with that id. Every
  step's process group is killed, the remaining steps are skipped, the workspace is cleaned up as after any job, and
  the evidence says `cancelled`.
- A cancel can overtake its job (the node forwards both at once). The runner remembers a cancel for a job that is not
  running for 2 minutes (at most 64 ids), so that job then does not run at all.
- Best effort: the gateway does not wait for the answer. A job that cannot be reached still ends by its own wall clock.
- A `cancel_run` that names an open process session closes it (runner 0.4.0+).

### Process sessions

Runner 0.4.0+ (feature `sessions_v1`) also keeps **process sessions**: a gateway-signed `session_open` creates a
workspace like a job and holds the runner, and each signed `session_op` starts a process, reads its output from a byte
offset, writes to its input, stops it or lists the processes, until a `close`, the idle limit, the wall clock or a
`cancel_run` ends it. That is how a model starts a server and tests it, or drives a REPL. See
[sandbox-sessions.md](sandbox-sessions.md).

### Inputs by reference

A run can use files the caller already stored on the gateway (uploads through `POST /v1/files`, or a previous run's
archive) without sending them again: `"inputs": [{"name": "data/in.csv", "file_id": "<32 hex>"}]`.

1. The gateway looks up each `file_id` among the calling key's own records. A record of another key, or an unknown id,
   is `404`; a quarantined, rejected or not yet scanned record is `409`. The size and SHA-256 come from the gateway's
   record, never from the client.
2. It picks a peer whose node and runner both list `inputs_v1` (`sandbox.node_features` and `sandbox.features` in the
   capabilities) and whose runner's input limits (`max_files`, `max_files_bytes`) cover the inline files plus the
   inputs. No such peer is a `503`.
3. It puts the references `{path, sha256, bytes, file_id}` in the signed `run_job` (`inputs`) together with a grant
   token (`input_grant`). The grant lets only that peer read only those records, through the node listener's
   `GET /v1/node/files/{file_id}` (the workspace-sync download), until the run can no longer be running; the gateway
   revokes it as soon as the run ends.
4. The node downloads each input with the grant, checks its size and SHA-256, and sends the content to the runner as
   `input_data` next to the unchanged envelope.
5. The runner checks every entry against the signed list (count, order, exact size, SHA-256) before it writes the files
   with the inline ones. Inline files and inputs share one count, one byte budget and one path namespace.

The answer lists the inputs (`inputs: [{name, file_id, sha256, bytes}]`) from the gateway's own records.

#### Files of a project

An input can also be a file of a project the caller can read: `"inputs": [{"project_id": "<32 hex>", "path":
"src/main.py"}]`, with an optional `"name"` for the path inside the job (default: the project path).

* The caller needs at least the viewer role. A project the caller cannot read, an unknown project and an unknown path
  are the same `404` (`inputs[N] was not found`), so ids and paths cannot be probed.
* The gateway takes the record id from the project's current manifest and the size and SHA-256 from the stored record,
  never from the client. The record belongs to the project, so the grant (one token, one owner) covers the project's
  records only: the peer cannot read the caller's own uploads or any id that is not listed.
* One run takes all its inputs from the caller's own files or all from one project. A mix, or two projects, is `400`
  (`inputs must all be your own files, or all files of one project`).
* The answer adds `project_id` and `path` to each input. The run uses the version of the project at request time; a
  later commit does not change a job in flight, because the records are immutable.
* Peer choice, trust levels and limits are the same as for the caller's own files. Nothing else about the project is
  sent: not its other files, name or members.

### Workspace snapshots

`POST /v1/runs` does not take them; the gateway's sandbox workspace tools do (`run_command`, `run_tests`, `git_status`,
`git_diff`, `git_log` on a project's node copy). Their signed `run_job` carries `workspace: {workspace_id, max_files,
max_bytes}`; the node holding that copy sends its files as `workspace_files`, and the runner (0.3.0+, feature
`workspace_v1`) writes them into the job's workspace and reports `evidence.workspace` (count, bytes, manifest digest).
See [sandbox-workspace-tools.md](sandbox-workspace-tools.md).

### Peer choice

The gateway sends a run only to an attached peer that is approved and routed (with `GATEWAY_NODE_REQUIRE_APPROVAL`),
online, whose `mode` serves the request's origin (`admin` for the admin key, otherwise `public`), whose `sandbox`
record reports `network: "none"`, whose runner limits cover `wall_s` and the number of steps, whose runner platform
record meets `requirements` ([peer-capabilities.md](peer-capabilities.md)), that handles inputs by reference when the
run has `inputs` (see above), whose node is at or above the caller's trust level
([gateway-trust-levels.md](gateway-trust-levels.md): the key's `min_trust`, raised by `X-P2P-Trust`; the job's argv,
environment and files are request data), and that has no run in progress. Among those it takes the least busy. There
is no fallback: no match is a `503`, and when only peers below the level match, `503 no_eligible_node`.

With `GATEWAY_RUN_PROBE=on` (the default), `requirements` are matched only against what the gateway's own toolchain
probe of that runner confirmed, not against the record as written; a runner whose probe is still pending or failed
matches no requirements ([probe-jobs.md](probe-jobs.md)). Runs without `requirements` are not affected.

**Windows runners** (since 2026-11-12, Windows VM release part 3b). A run whose `requirements` name no `os` never goes
to a runner whose record says `windows`: its steps were written for the POSIX commands every runner had before
(`sh`, `python3`, `uname`). A run for Windows asks for it, for example
`"requirements": {"os": "windows"}` with steps such as `["cmd.exe", "/d", "/c", "ver"]` or `["powershell.exe",
"-NoProfile", "-Command", "..."]`. When only Windows runners would match, the answer is `503` and says so. Project
copies (workspace sync) are not placed on a node whose runner is Windows either, so the workspace tools that run
POSIX commands on a copy never meet Windows.

### Answer

```json
{"object": "run", "id": "run-3f2a9c1e5b7d4a60", "status": "succeeded", "peer": "compose-node-1a2b3c",
 "verification": "self_reported",
 "evidence": {"job_id": "run-3f2a9c1e5b7d4a60", "runner_version": "0.3.0", "status": "succeeded",
   "started_at": "2026-11-08T12:00:00.123Z", "duration_ms": 812,
   "steps": [{"index": 0, "argv": ["python3", "main.py"], "cwd": "", "exit_code": 0, "timed_out": false,
     "duration_ms": 640, "stdout": "hello\n", "stderr": "", "stdout_bytes": 6, "stderr_bytes": 0, "truncated": false}],
   "artifact": {"name": "run-3f2a9c1e5b7d4a60.zip", "bytes": 214, "sha256": "<64 hex>",
     "files": [{"path": "out/result.txt", "bytes": 2, "sha256": "<64 hex of the file's content>"}],
     "skipped": 0, "truncated": false, "id": "<32 hex>", "state": "available",
     "download_path": "/v1/artifacts/<32 hex>/download"}}}
```

`artifact.files` has one `{path, bytes, sha256}` entry per file in the archive, sorted by path. It is the same
file-reference shape that workspace sync uses ([projects-and-workspaces.md](projects-and-workspaces.md)), so a run's
outputs can go into a workspace commit directly. The gateway opens the archive and checks every member against this
list before it answers: a member that is missing, extra, listed twice, not a regular file, named with `..` or an
absolute path, or whose size or SHA-256 differs makes the whole answer a 502. Decompression stops at the listed sizes
(64 MiB in total at most), so a ZIP bomb cannot get past it.

The archive is kept in the artifact registry ([artifacts-and-exports.md](artifacts-and-exports.md)) for
`GATEWAY_EXPORT_TTL_SEC` (default 7 days), owned by the calling key, with the job id and the gateway's own record of the
peer as provenance. It is listed at `GET /v1/jobs/{run id}/files`. When the registry refuses it (quota, size, an empty
archive that is not a valid ZIP type) the archive comes back inline as `artifact_zip_b64` and `artifact.store_error`
says why (`quota`, `too_large`, `type`, `unavailable`).

| Status | Meaning |
|---|---|
| 200 | The job ran; `status` says how it ended (a failing command is still a 200) |
| 400 | The request breaks a rule (the message names the field), an unknown or repeated `X-P2P-Trust` header, or the runner refused it for its shape |
| 401 / 403 | No key, or not the admin key with `GATEWAY_EXEC=admin` |
| 404 | `GATEWAY_EXEC=off` (the default) |
| 413 | Body over `GATEWAY_RUN_MAX_REQUEST_BYTES` |
| 429 | Per-key rate or concurrency limit |
| 502 | The peer refused the job for another reason, went offline, or its answer did not validate |
| 503 | No peer meets the request, all matching peers are busy, the runners that claim the requirements are still being probed, `GATEWAY_RUN_MAX_CONCURRENT` runs are in flight, or (code `no_eligible_node`) only peers below the caller's trust level match |
| 504 | No answer within `wall_s` + 60 s |

### Job confinement

The runner starts every job step and session process through its own binary in a helper mode (argv[0]
`p2psandbox-confine`): the helper sets `no_new_privs` on its thread, applies a
[Landlock](https://docs.kernel.org/userspace-api/landlock.html) ruleset, and then execs the command. Landlock is a
Linux security module that lets an unprivileged process restrict itself and everything it starts, so the runner needs
no capability and no setuid helper. The ruleset handles every write right the kernel's Landlock ABI knows (write,
truncate, create, remove, rename and link of files, directories, sockets, FIFOs, devices and symlinks) and grants them
only beneath the job's workspace, plus writing existing files under `/dev` (such as `/dev/null`) and all of
`/dev/shm` (which the runner empties after every job and session). Reading and executing stay allowed everywhere. With Landlock ABI 6 or newer (Linux 6.12+), the job also
cannot signal processes outside its domain or connect to their abstract Unix sockets. The ruleset is inherited by every
process the job starts and cannot be lifted.

`P2P_SANDBOX_CONFINE` ([../commands/p2psandbox.md](../commands/p2psandbox.md)) chooses `auto` (default: confine when
the kernel supports it, warn otherwise), `require` (refuse to start without it) or `off`. At start-up the runner runs the
helper once, end to end, so a kernel or seccomp profile that blocks Landlock is found then, not by every job failing.
The helper fails closed: if the ruleset cannot be applied, it exits 126 and the command never runs. `GET
/v1/sandbox/info` reports `confinement` (`landlock` or `none`) and `landlock_abi`.

Tested: `confine_test.go` (a confined step and a session process cannot create, change, remove, rename into or link
to a directory outside the workspace, nor write the work root, while the same steps unconfined can; the whole runner
suite also passes with every runner confined, `P2P_SANDBOX_TEST_CONFINE=1`), and `TestConfineE2E` in the real container
([../commands/sandbox-session-e2e.md](../commands/sandbox-session-e2e.md)): a job cannot delete the runner's socket.

### Windows runner

The "with Windows" release ([volunteer-windows-vm.md](volunteer-windows-vm.md)) runs a Windows build of the runner,
`p2psandbox.exe`, inside its Windows 11 VM, so jobs that need Windows run on Windows. The job format, the envelope
checks and the evidence are the same; what changes is how a job is bounded, since Windows has no Landlock, no rlimits,
no network namespace and no PID 1 that reaps everything. Configuration:
[../commands/p2psandbox.md](../commands/p2psandbox.md#windows-p2psandboxexe). Status: implemented and built for
Windows amd64 and arm64 on 2026-11-12; its Windows tests run on the PC (see Test evidence). The VM's install script,
firewall rules, gateway key delivery and the bridge to the node are the next slices.

| On Linux | On Windows |
|---|---|
| Unix socket shared with the node | TCP port (`P2P_SANDBOX_LISTEN`, default `127.0.0.1:7400`); it carries no secret, since a request the gateway did not sign does nothing |
| No network interface (`network_mode: none`), checked at start | Windows Firewall on with outbound connections blocked in the Domain, Private and Public profiles and no outbound allow rule but the DHCP client's, checked at start (`Get-NetFirewallProfile`, `Get-NetFirewallRule`) |
| Non-root UID; root refused | A dedicated standard account; an elevated token and SYSTEM, LOCAL SERVICE and NETWORK SERVICE refused |
| Landlock helper: writes only beneath the workspace | Job helper: a job object, and the command at **low integrity**; the workspace is the only low-labelled folder it gets |
| Process group killed; PID 1 kills and reaps every other process | The helper holds the job object's only handle, so killing it ends the whole tree (kill on close, no breakaway); with `P2P_SANDBOX_KILL_ALL=1` every other process of the account is ended after each job |
| `RLIMIT_NPROC`, `NOFILE`, `FSIZE`; cgroup limits | Job object limits: process count (`P2P_SANDBOX_MAX_PROCS`) and committed memory (`P2P_SANDBOX_MAX_JOB_MEMORY_MB`) per step; the VM's disk and RAM |
| `/dev/shm` emptied after each job | The account's low-integrity stores (`AppData\LocalLow`, `AppData\Local\Temp\Low`, `HKCU\Software\AppDataLow`) emptied after each job, with `P2P_SANDBOX_KILL_ALL=1` |
| `PATH` `/usr/local/sbin:...`; any file with the execute bit | `PATH` of system folders and Windows PowerShell (`P2P_SANDBOX_PATH` adds toolchains); `.exe` and `.com` only, a batch file runs through `cmd.exe /c` |
| `HOME`, `TMPDIR` in the workspace | Also `TEMP`, `TMP`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA` in the workspace, and `SystemRoot`, `windir`, `ComSpec`, `PATHEXT`; a job cannot replace them, names are compared without case |
| Symlinks never followed | Symlinks and junctions never followed (`safeJoin` and `collect` refuse them) |

How a step runs on Windows:

1. The runner makes the job's workspace and gives it the low mandatory label (SDDL `S:(ML;OICI;NW;;;LW)`) before it
   writes any file, so every file and folder created inside inherits it. The rest of the work root stays at medium.
2. It starts its own program as the job helper: `p2psandbox-confine <max procs> <memory MiB> <command> <argv...>`.
3. The helper creates a job object (kill on close, die on unhandled exception, the process and memory limits, every UI
   restriction, no breakaway), puts itself in it, makes a copy of its own token with the low integrity level
   (S-1-16-4096) and only then starts the command with that token. The command and everything it starts are in the
   job and at low integrity from their first instruction. If any of this fails, the helper exits 126 and the command
   does not run. The command gets the environment that the runner built for the job
   ([Job environment](#job-environment)), never the account's own (fixed
   2026-11-12: before, Go's `os/exec` built a token-started command's environment from the account's defaults, so a
   confined job lost the fixed `PATH` and its own `env` and saw the account's variables; found by the PC run of
   `TestGatewayOSToolScripts`, now checked by `TestJobEnvironmentIsTheRunners`).
4. When the command ends, times out or is cancelled, the helper ends or is killed. Its handle was the job's only one, so
   Windows ends every process still in the job.
5. With `P2P_SANDBOX_KILL_ALL=1` (the VM's dedicated account), the runner then ends every other process of its account
   (a job can start one outside its job object, for example through WMI or the Task Scheduler) and empties the
   low-integrity stores. Then it collects the outputs.

What low integrity gives: Windows mandatory integrity control does not let a low-integrity process write any object
labelled medium (files, folders, registry keys, processes, named objects) or read a medium process's memory. So a job
can write its workspace but not the work root, other folders or the runner's files, and it cannot open the runner or the
helper to read or write their memory, duplicate their handles (which would give it the job object), start threads in
them or suspend them. Window messages from low to medium windows are blocked too (UI privilege isolation). This is the
Windows counterpart of the Landlock guarantee above. Info reports `confinement: "job_object"`.

One right is not covered: Windows lets a lower integrity level end a process (the PC test showed a job could end the
runner). The runner therefore takes `PROCESS_TERMINATE` out of its own process's access list at start (SYSTEM and
Administrators keep it, so the VM's task can still stop it), and before serving it ends what an earlier run left
behind: with `P2P_SANDBOX_KILL_ALL=1` every other process of its account, then every leftover workspace. A job that
ends its own helper only ends its own step.

Tested: `internal/sandbox/sys_windows_test.go` and `cmd/p2psandbox/main_windows_test.go`, on Windows (Test evidence).

## 3. How it is secure

**Threat model (STRIDE).** Assets: the peer operator's machine and other containers, the node's identity key, the
gateway and other tenants' data, and the integrity of the evidence. Attackers: an API client who sends hostile code
(expected: running untrusted code is the feature), a compromised or dishonest node, a job that tries to escape or to
persist, and a dishonest peer that fakes results.

| Threat | Control | Reference |
|---|---|---|
| The job reaches the network (exfiltration, attacks on the LAN, SSRF) | `network_mode: none` in Compose; the runner checks `/sys/class/net` has only `lo` and refuses to start otherwise; the gateway refuses a runner whose record is not `network: "none"` | NIST SC-7, CWE-918 |
| The job escapes to the host or the node | Separate container; read-only root; `cap_drop: ALL`; `no-new-privileges`; Docker's default seccomp profile (never unconfined); non-root UID 10002, a different user from the node (10001); `PR_SET_NO_NEW_PRIVS`; tmpfs `nosuid,nodev` | CIS Docker 5.3, 5.12, 5.21, 5.25; CWE-250; NSA/CISA Kubernetes Hardening |
| A compromised node or a job runs code the gateway did not sign | The runner verifies the gateway's Ed25519 envelope itself (gateway id, TTL, skew, signature) with its own replay cache; `/v1/sandbox/run` accepts only `run_job` | CWE-345, CWE-294, NIST SC-8(1) |
| A node or a job stops someone else's job | `/v1/sandbox/cancel` accepts only a gateway-signed `cancel_run`, once (replay cache), and stops only the job id it names; the gateway only names its own job ids | CWE-284, CWE-345, CWE-294 |
| Abandoned jobs keep a volunteer's machine busy | The gateway withdraws or cancels every run and probe it stops waiting for; the runner stops it at once | CWE-400, NIST SC-5 |
| The job leaves a process behind to watch or tamper with the next job | Each step has its own process group, killed at its timeout; after the job the runner (PID 1) kills every other process and reaps them; it refuses to start when it is not PID 1 | CWE-668, CWE-404 |
| The job replaces the runner's socket to intercept the node | Landlock job confinement (below) denies every write outside the job's workspace, so the socket cannot be removed or replaced; as a second line, after each job the runner checks the socket inode, and if it changed it answers, then exits with code 3 so the container restarts clean | CWE-693, CWE-284 |
| The job leaves files for a later job, or changes files the runner's UID owns | Landlock job confinement: a job may create, change, rename and remove files only beneath its own workspace (deleted after it); elsewhere it may only read and execute. `/tmp`, the work root and the socket directory are read-only to it | CWE-732, NIST AC-6, SC-4 |
| The job reads the runner's memory (the current envelope) through `ptrace` or `/proc` | `PR_SET_DUMPABLE=0` on the runner; the job only has the runner's UID, not `CAP_SYS_PTRACE` | CWE-200 |
| Shell injection through arguments | `argv` arrays only, started with `execve`; no shell parses them; a shell string is refused (400) at the gateway | CWE-78, CWE-88 |
| Path traversal through file names, `cwd` or `collect` | Allow-listed path components, no `..`, no absolute paths or backslashes, `O_NOFOLLOW` writes, collection never follows symlinks and checks every component | CWE-22, CWE-59 |
| Gzip bombs, fork bombs, disk or output floods | Decompression bound; `RLIMIT_NPROC`, `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, `RLIMIT_CORE=0`; Compose `pids_limit`, `mem_limit`, `cpus`, tmpfs sizes; step and job timeouts; output caps; bounded request (12 MiB), signed command, runner answer (96 MiB at the node) and result (24 MiB at the gateway); one job per runner; `GATEWAY_RUN_MAX_CONCURRENT` | CWE-400, CWE-409, CWE-770 |
| Loader tricks through the environment | Environment built from scratch; `LD_*` and the runner's own names refused | CWE-427 |
| A job's variables act as settings of the programs that start its command | They reach the runner's helper mode only under a prefix, the helper programs only as data in the request, and the command under their own names ([Job environment](#job-environment)) | CWE-15, CWE-454, NIST CM-7 |
| A dishonest peer fakes or replays results | The evidence must name this run's job id; it is rebuilt from allow-listed fields (unknown fields dropped); strings are bounded and must be UTF-8; the archive's size and SHA-256 are recomputed; the answer is labelled `self_reported` | CWE-345, CWE-354, ASVS V5.1 |
| Hostile text from a peer reaches logs or the client's error | Peer error text passes only for `invalid_argument` and only when it matches a short allow-list; logs carry ids and codes, never argv, env, files or output | CWE-117, CWE-209, CWE-532 |
| Anyone with a key uses volunteer machines to run code | Off by default (`GATEWAY_EXEC=off` answers 404); `admin` allows only the admin key; the node and runner are both opt-in; the peer's `mode` decides which origins it serves; with approval on, only approved peers get runs | NIST CM-7, AC-3, AC-6 |
| A run reads another tenant's stored files through `inputs` | Inputs resolve only among the calling key's own records (others are 404, so ids cannot be probed); the grant names one peer, exact file ids with their digests and sizes, a fetch cap and an expiry, and is revoked when the run ends | CWE-639, CWE-204, CWE-613, NIST AC-3 |
| A node changes an input on its way to the runner | `input_data` is outside the signature, so the runner checks each entry's exact size and SHA-256 against the signed `inputs` list; the node can withhold an input (the job is refused) but not change one | CWE-345, NIST SI-7 |
| Input downloads fill the node's memory or disk | Count (256) and total (64 MiB at the node, the runner's `max_files_bytes` at the gateway) are checked before any download; each download reads at most the signed size plus one byte; the files live in a private 0700 temporary folder that is removed after the job | CWE-400, CWE-770, CWE-377, CWE-459 |
| One tenant reads another tenant's archive | Archives are owned by the calling key; the registry checks the owner on every id (foreign ids are 404) and applies its type allow-list, quota and quarantine | OWASP API1, CWE-639, CWE-434 |
| No record of who ran what | One gateway log line per run (job id, key id, peer, status, duration) plus the access log line with the job id and node | NIST AU-2, AU-3, AU-12 |

**On Windows** (`p2psandbox.exe` in the VM), the rows above that rely on Linux are met this way:

| Threat | Control | Reference |
|---|---|---|
| The job reaches the network | Windows Firewall blocks outbound connections in every profile and has no outbound allow rule but the DHCP client's (a rule by program would let a job out by starting that program); the runner refuses to start otherwise; the VM sits on an internal Docker network | NIST SC-7, CWE-636 |
| The job opens the runner or the helper (takes the job object's handle, lifts the limits, tampers with later jobs) | Jobs run at low integrity; mandatory integrity control denies memory, handle, thread and suspend access to medium processes | CWE-284, CWE-269, NIST AC-6, SC-39 |
| The job ends the runner, so its own processes run on beside the next job | The runner's process access list has no `PROCESS_TERMINATE` for its account (a low process cannot change that list); a restarted runner first ends every other process of its account and removes leftover workspaces | CWE-284, CWE-668, NIST SC-6 |
| The job writes outside its workspace or leaves files for a later job | Low integrity, and only the workspace is labelled low; the account's low-integrity stores are emptied after each job | CWE-732, CWE-212, NIST SC-4 |
| The job leaves a process behind | Kill-on-close job object without breakaway; with KillAll, every other process of the account is ended after each job | CWE-404, CWE-668 |
| Process bombs, memory floods, a crash dialog that holds a step open | Job object process and memory limits; step and job timeouts; `SetErrorMode` and die on unhandled exception | CWE-400, CWE-770 |
| The job uses the clipboard, other windows, display settings, or logs the machine off | Every job object UI restriction | NIST SC-4 |
| The runner runs as an administrator or a service account and a job inherits that | Refuses an elevated token and SYSTEM, LOCAL SERVICE and NETWORK SERVICE | CWE-250, NIST AC-6 |
| Junctions or symlinks trick `collect` into reading outside the workspace | Refused by `safeJoin`; `collect` takes regular files only | CWE-59 |
| A job replaces `PATH` or `SystemRoot` with a differently cased name | Fixed names compared without case | CWE-454 |
| A configured path searches a relative or variable folder | `P2P_SANDBOX_PATH` and the work root take absolute drive-letter folders only, no `%` or quotes | CWE-426, CWE-22 |

These are engineering controls, not a compliance claim; formal compliance needs an assessment.

## 4. How to use it

### Try it in the integration stack

From the repository root, after `python deploy/generate_env.py`:

```sh
NODE_LANG=go GATEWAY_EXEC=all \
P2P_NODE_SANDBOX_SOCKET=/run/p2p-sandbox/sandbox.sock SMOKE_SANDBOX=1 \
docker compose -f deploy/compose.yml --env-file deploy/.env --profile sandbox up --build --wait

NODE_LANG=go GATEWAY_EXEC=all P2P_NODE_SANDBOX_SOCKET=/run/p2p-sandbox/sandbox.sock SMOKE_SANDBOX=1 \
docker compose -f deploy/compose.yml --env-file deploy/.env --profile sandbox --profile test run --rm smoke
```

The smoke test runs a job with an input file and an artifact, then checks the isolation: no network, no write to the
root filesystem, UID 10002, a step stopped at its timeout, no leftover process, and a shell string refused.

### Call the API

```sh
SRC='print("hello from the sandbox")'
B64=$(printf '%s' "$SRC" | gzip -c | base64 -w0)
SHA=$(printf '%s' "$SRC" | sha256sum | cut -d' ' -f1)
curl -sS http://127.0.0.1:8080/v1/runs -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d "{\"files\":[{\"name\":\"main.py\",\"gzip_b64\":\"$B64\",\"sha256\":\"$SHA\"}],
       \"steps\":[{\"argv\":[\"python3\",\"main.py\"]}],\"wall_s\":60}"
```

Request fields:

| Field | Type | Default | Rule |
|---|---|---|---|
| `steps` | list of 1-16 objects | required | `argv`: 1-64 strings, each at most 4096 bytes, no NUL, `argv[0]` not empty; `cwd`: a clean relative path (default the workspace root); `timeout_s`: 1-`wall_s` (default `wall_s`) |
| `files` | list of at most 256 objects | none | exactly `{name, gzip_b64, sha256}`; `name` a clean relative path, unique; `sha256` of the uncompressed bytes, 64 lower-case hex. The runner bounds the decoded total (8 MiB by default) |
| `env` | object of at most 32 strings | none | names `[A-Z_][A-Z0-9_]{0,63}`, not `LD_*`, `HOME`, `TMPDIR`, `PATH`, `PWD`, `SHELL`, `USER`; values at most 4096 bytes, no NUL |
| `collect` | list of at most 32 paths | none | clean relative paths (files or directories) to put in the archive |
| `wall_s` | whole number 1-3600 | 300 | the whole job; the peer's runner must allow it (`P2P_SANDBOX_MAX_WALL_S`, default 600) |
| `stop_on_failure` | bool | true | stop after the first step that does not exit 0 |
| `inputs` | list of objects | none | exactly `{name, file_id}`: `name` a clean relative path, unique among `files` and `inputs`; `file_id` 32 lower-case hex, a record of the calling key (see "Inputs by reference"). `files` plus `inputs` at most 256; the inputs' total at most 64 MiB and within the chosen runner's `max_files_bytes` |
| `requirements` | object | none | as for chat ([peer-capabilities.md](peer-capabilities.md)), matched against the runner's own platform record; without `os` the run never goes to a Windows runner (`"os": "windows"` asks for one) |

Any other field is a `400`.

A run with an uploaded file as input:

```sh
FID=$(curl -sS http://127.0.0.1:8080/v1/files -H "Authorization: Bearer $KEY" -F file=@table.csv | jq -r .id)
curl -sS http://127.0.0.1:8080/v1/runs -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d "{\"inputs\":[{\"name\":\"in/table.csv\",\"file_id\":\"$FID\"}],
       \"steps\":[{\"argv\":[\"python3\",\"-c\",\"print(open('in/table.csv').read())\"]}],\"wall_s\":60}"
```

### Give a peer a sandbox

With the peer-node Compose file (Go node), one option does it:
`deploy/peer-node/setup.sh ... --sandbox base` (or `dev-core-debian12`, `dev-core-ubi9`, `dev-core-ubuntu2604`; `setup.ps1 -Sandbox` on
Windows). It turns on the `sandbox` profile of `deploy/peer-node/compose.yml` and sets the node's socket
([configuration/peer-node-compose.md](../configuration/peer-node-compose.md), [commands/peer-node-setup.md](../commands/peer-node-setup.md)).

By hand, for any other set-up:

1. Run the runner container next to the Go node with the settings of `deploy/compose.yml`'s `sandbox` service (no
   network, read-only, `cap_drop: ALL`, `no-new-privileges`, limits, tmpfs `/work`, `init: false`).
2. Share a tmpfs volume for the socket: the runner mounts it read-write at `/run/p2p-sandbox`, the node read-only.
3. Give the runner the gateway id and the gateway's node public key (`P2P_SANDBOX_GATEWAY_ID`,
   `P2P_SANDBOX_GATEWAY_PUBKEY_FILE`), the same values the node has.
4. Set `P2P_NODE_SANDBOX_SOCKET=/run/p2p-sandbox/sandbox.sock` on the node (`sandbox_socket` in `node.json` for a
   native node).
5. On the gateway set `GATEWAY_EXEC=admin` (or `all`). Keep `GATEWAY_NODE_REQUIRE_APPROVAL=true` on any gateway that
   accepts other people's nodes.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Go standard library | toolchain of `golang:1.27.4-alpine` (build), module `go 1.22` | Runner, node and gateway code; no third-party Go module was added | `govulncheck` on 2026-11-11 (cloud, Go 1.27.4): no vulnerabilities found in the node module; Go 1.27.3 had one, GO-2026-6859 / CVE-2026-97054, see `docs/SECURITY-LOG.md` (2026-11-11, Go 1.27.4). Commands below |
| `golang:1.27.4-alpine` | `@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf` | Build stage | Same pinned image as `deploy/Dockerfile.node.go`; no new image |
| `python:3.13-slim` | `@sha256:aaf08c5490d52cd92bc27142a5215b1e47355a5eaf9adfad2a0fbc022d0b5490` | Runtime: Debian slim with `sh`, coreutils and Python 3.13 for jobs | Same pinned image as `deploy/Dockerfile.node.python`; scan with Trivy or Grype before release (not run: no Docker daemon in the cloud container) |

## 6. Limitations and known risks

- **Evidence is self-reported.** A dishonest peer can fake output or an archive; the gateway can only check that the
  answer is well formed and consistent. Do not use a run's result for a security decision without checking it
  yourself. Signed runner images and attestations are planned with phase 4.
- **Jobs share the runner's UID.** The runner has no capability to switch UIDs, so Landlock confinement (below) is what
  keeps a job's writes inside its workspace. Without Landlock (a kernel older than 5.13 or with Landlock disabled, or
  `P2P_SANDBOX_CONFINE=off`), a job could replace the socket (the runner then stops, exit 3) and leave files in `/tmp`
  or the work root for a later job. Info reports `confinement: "none"` then, and `P2P_SANDBOX_CONFINE=require` refuses
  to start instead. Either way a job can fill the workspace tmpfs (bounded by its size) and cannot read the runner's
  memory (non-dumpable).
- **`/dev/shm` stays writable** to confined jobs (POSIX shared memory and semaphores need it). The runner empties it
  after every job and session, once no job process is left (only when it is PID 1, as in every Compose file), so
  nothing written there reaches the next job.
- **Docker's default seccomp profile allows `ptrace`** of processes of the same UID. The runner is non-dumpable, so it
  is not a target; jobs can trace their own processes.
- **Workspaces on the Go node only; inputs by reference on every node.** The Python node (`p2pnode/sandbox.py`), the
  TypeScript node (`src/sandbox.ts`), the Rust node (`src/sandbox.rs`) and the C++ node (`src/sandbox.cpp`) list
  `inputs_v1` since 2026-11-12: each downloads every input with its session token and the grant, checks the signed
  size and SHA-256, and sends the content as `input_data`, as the Go node does. No node but Go and Python lists `workspace_v1`: the Python node does since 2026-11-17, only when its operator set `workspace_root` (project copies, [node-workspace-sync.md](node-workspace-sync.md#python-node)), and sends the copy's files as `workspace_files`. Each node refuses what it does not list with
  `failed_precondition` if it arrives anyway. The Rust and
  C++ nodes use a runner on Unix hosts only and refuse `sandbox_socket` on Windows. `setup.sh` / `setup.ps1 --sandbox` still
  install the Go node, which has every feature; a node of another language with a runner is set up by hand with
  `P2P_NODE_SANDBOX_SOCKET` ([commands/node-entrypoint.md](../commands/node-entrypoint.md)).
- **Windows runner: tests on Windows only.** The cloud builds and vets it and compiles its tests; the tests themselves
  run on the PC (Test evidence). Do not ship the "with Windows" release before they pass there.
- **Windows: jobs share the runner's account.** A standard account cannot start processes as another user without a
  password or a service, so low integrity is what separates a job from the runner, together with the runner's own
  access list, which leaves out the right to end it (Windows lets a low process end a medium one; the PC test of
  2026-11-12 showed it).
- **Windows: other low-labelled folders.** Programs such as Internet Explorer create more low-labelled folders in a
  profile after an interactive logon; the runner empties only the three default stores. The VM's runner account never
  logs on interactively. A fresh VM disk per start (planned) removes the rest.
- **Windows: firewall rules by program.** A Windows Firewall allow rule that names `p2psandbox.exe` also applies to a
  copy a job starts, so the VM's rules (next slice) must also name the local port and the one remote address.
- **Windows: no per-file size or open-file limit.** The VM's disk size bounds what a job writes;
  `P2P_SANDBOX_MAX_OPEN_FILES` and `P2P_SANDBOX_MAX_FILE_BYTES` are not used there.
- **Windows: programs that write outside the workspace fail.** `APPDATA`, `LOCALAPPDATA`, `TEMP` and `USERPROFILE`
  point into the workspace, so `pip install --user` and tool caches work; installers and tools that write `HKCU` or
  their own folders do not.
- **Windows: `P2P_SANDBOX_KILL_ALL=1` only on a dedicated account.** On a desktop account it would end the user's own
  programs and empty their low-integrity stores. It is off by default.
- **Go gateway only.** The Python, TypeScript and Rust gateways have no `/v1/runs`.
- **Cancel is best effort.** The gateway frees the peer's run slot when it gives up and sends `cancel_run` at the
  next heartbeat. Until the runner has stopped the job, a new run sent there gets `503` busy. A cancel that cannot be
  delivered (peer offline for more than the envelope's 60 s) does nothing; the job then ends by its own wall clock.
- **Envelopes are not bound to one peer.** As for every node command, a signed `run_job` names the gateway, not the
  peer. Each node only receives its own commands, and the runner's replay cache allows each envelope once.
- **`RLIMIT_NPROC` counts per UID per host.** Several sandbox containers on one host share the count of UID 10002.
- **Inputs by reference: own records only.** A run can use the calling key's uploads and archives, not a project's
  files yet (projects have their own access rules; a follow-up). The inputs must arrive within the signed envelope's
  60 s life: the node downloads them before it forwards the job, so very large inputs on a slow link can make the runner
  refuse the envelope as `expired`. Keep inputs within the runner's default 8 MiB budget, or raise
  `P2P_SANDBOX_MAX_FILES_BYTES` on fast links only.
- **The archive is a ZIP of untrusted content.** The gateway checks its member names, types, sizes and digests, but
  the content itself is whatever the job wrote. Treat it like any download from an untrusted source.
- **The web download button lists the web app key's artifacts only.** The archive is downloadable through the API
  (`GET /v1/artifacts/{id}/download`) and, for the web app's own key, from the Results page
  ([web-results.md](web-results.md)).
- **The base image has few tools** (sh, coreutils, Python 3.13). The dev-core images add git, gcc/g++/make, pytest and
  Node.js ([dev-images.md](dev-images.md)).
- **Not in the root `docker-compose.yml`.** The dev stack there has no `sandbox` service; use `deploy/compose.yml`
  (tests) or `deploy/peer-node/compose.yml` (a real peer, profile `sandbox`).

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `POST /v1/runs` answers 404 | `GATEWAY_EXEC` is `off` (the default). Set `admin` or `all`; it needs `GATEWAY_NODE_LISTEN` |
| 503 "no sandbox peer is available" | No attached peer advertises a runner. Check the node has `P2P_NODE_SANDBOX_SOCKET`, the runner is healthy, and wait up to 30 s (the node re-sends its capabilities when the runner appears). The gateway logs `sent an invalid sandbox record` when the record was refused, for example `network is not none` |
| 503 with the requirements in the message | The runner's platform record does not meet them, or its toolchain probe did not confirm them; see `sandbox.probe` in `GET /v1/peers/capabilities` ([probe-jobs.md](probe-jobs.md)) and the runner's `p2psandbox --check` output |
| 503 "still being probed" | The runner just started and its toolchain probe is in flight; retry after `Retry-After` |
| 503 "the matching peers run Windows" | The only free runners are Windows runners and the run names no OS. Add `"requirements": {"os": "windows"}` (and Windows commands), or attach a Linux runner |
| 503 "every matching sandbox peer is busy" | Each runner takes one job at a time; retry after `Retry-After` |
| Runner exits 2 at start | Read its log line: running as root, not PID 1 (remove `init: true`), network present (use `network_mode: none`), or a missing gateway key file |
| Windows: "this account needs full control of the runner's work folder" | The folder gives your account only "Modify", which is usual on a second drive. Windows lets an account set the label of a workspace only with full control. Use a folder below `%LOCALAPPDATA%`, or grant it for the work folder only, in a normal window: `icacls "D:\p2p-work" /grant "$($env:USERNAME):(OI)(CI)F"`. Nothing runs until then |
| Runner exits 3 | A job replaced its socket. The container must be restarted; investigate the job that ran last |
| Step `start_error: not_found` | `argv[0]` is not on the runner's `PATH` (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`) |
| Step `exit_code: -1`, `signal: killed` | The step hit its timeout or a cgroup limit (memory, pids) |
| 503 "no sandbox peer accepts these inputs by reference" | No peer's node and runner both list `inputs_v1` (update both images), or the inputs are larger than the runner's `max_files_bytes` |
| 404 or 409 for `inputs[N]` | 404: the file id is not one of the calling key's records. 409: the record is quarantined, rejected or still being scanned |
| 409 "an input changed on the gateway" | The record was deleted or replaced after the run was signed, or the grant was refused; retry |
| Runner refuses with `expired` on a run with inputs | The node took longer than the envelope's 60 s to download the inputs; use smaller inputs or a faster link |
| `artifact.store_error: type` | The archive was empty or not a valid ZIP; it is returned inline |
| Windows runner exits 2 "refusing to run elevated" | Started from an administrator prompt or as a service account. Run it as the dedicated standard account |
| Windows runner exits 2 "Windows Firewall profile ... must be on with outbound connections blocked" | Run, as an administrator: `netsh advfirewall set allprofiles state on` and `netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound`, then add the runner's allow rules (the VM's install script does both) |
| Windows runner exits 2 "Windows Firewall has N enabled outbound allow rule(s)" | A rule lets some program out, and a job could start it. On the runner's machine (the VM), as an administrator: `Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True \| Where-Object Name -ne 'CoreNet-DHCP-Out' \| Disable-NetFirewallRule`. On a desktop, use `P2P_SANDBOX_ALLOW_NETWORK=1` for tests only (no jobs are sent) |
| Windows runner exits 2 "job helper self check failed" | The job object or the low-integrity start failed, or the work root does not let the runner account change permissions (`WRITE_OWNER`). Give the runner account full control of `P2P_SANDBOX_WORK_DIR` |
| Windows runner exits 2 "--env-file line N ..." | Line N of the settings file is not `P2P_SANDBOX_NAME=value`, repeats a name, or holds a control character. The message never shows the line; open the file to fix it |
| Windows runner leaves no message | It was started by a scheduled task, which has no console: set `P2P_SANDBOX_LOG_FILE` (the VM uses `C:\p2p\log\runner.log`) |
| Windows step exits 126 | The job helper could not set up the job object or the low-integrity token; the command did not run. Check the runner's start-up self check |
| Windows step cannot write a file it expects to | Jobs run at low integrity and may write only inside their workspace (and `TEMP`, `APPDATA`, `LOCALAPPDATA` there). Write to the workspace |

**Verify with:**

```sh
cd P2P-AI-Nodes/Go && go vet ./... && go test -race ./... && govulncheck ./...
cd P2P-AI-Gateways/Go && go vet ./... && go test -race ./... && govulncheck ./...
docker build -f deploy/Dockerfile.sandbox -t p2p-ai/sandbox:dev . && trivy image p2p-ai/sandbox:dev
```

## 8. Test evidence

- Windows runner, cloud build, vet and test compile for amd64 and arm64, Linux suites unchanged:
  [HistoryTest/runs/2026-11-12_174029Z_sandbox-windows_68355e0](../../HistoryTest/runs/2026-11-12_174029Z_sandbox-windows_68355e0/RUN.md)
  (pass, 10 checks); with the outbound-rule check added to the firewall check, and its parser test also run on Linux:
  [HistoryTest/runs/2026-11-12_174744Z_sandbox-windows_5d1d0c1](../../HistoryTest/runs/2026-11-12_174744Z_sandbox-windows_5d1d0c1/RUN.md)
  (pass, 11 checks); with the termination fix, the clean start and the settings and log files:
  [HistoryTest/runs/2026-11-12_175530Z_sandbox-windows_6fadfb7](../../HistoryTest/runs/2026-11-12_175530Z_sandbox-windows_6fadfb7/RUN.md)
  (pass, 11 checks). Docs checks (bundle, API docs, links and anchors):
  [HistoryTest/runs/2026-11-12_173957Z_docs-sandbox-windows_68355e0](../../HistoryTest/runs/2026-11-12_173957Z_docs-sandbox-windows_68355e0/RUN.md)
  (pass); after the fixes for the PC run on 733ca156 (the protection test skips when elevated, the log file test
  closes its file):
  [2026-11-12_180228Z_sandbox-windows_81db6ec](../../HistoryTest/runs/2026-11-12_180228Z_sandbox-windows_81db6ec/RUN.md) (pass, 11 checks).
- Windows tests on the PC (Windows 11, Go 1.27.3, a fresh clone of each commit, no Docker):
  - first run, elevated prompt: [2026-11-12_182634Z_sandbox-windows_5d1d0c1](../../HistoryTest/runs/2026-11-12_182634Z_sandbox-windows_5d1d0c1/RUN.md) (pass; it showed that a job
    could end the runner and the helper with `PROCESS_TERMINATE`, fixed in 733ca156); restricted-token run:
    [2026-11-12_182635Z_sandbox-windows_68355e0](../../HistoryTest/runs/2026-11-12_182635Z_sandbox-windows_68355e0/RUN.md) (pass).
  - on 733ca156 (the termination fix): elevated [2026-11-12_182635Z_sandbox-windows_733ca15](../../HistoryTest/runs/2026-11-12_182635Z_sandbox-windows_733ca15/RUN.md) (fail:
    `TestJobCannotEndAProtectedRunner`, because Administrators keep full access in an elevated session, and
    `TestOpenLogFile`'s clean-up) and restricted token [2026-11-12_182635Z_sandbox-windows_733ca15-2](../../HistoryTest/runs/2026-11-12_182635Z_sandbox-windows_733ca15-2/RUN.md) (fail:
    `TestOpenLogFile` only). Both fixed in 310b9f0c (the protection test skips when elevated; the test closes the file).
  - on 81db6ec2, at true medium integrity (S-1-16-8192) through explorer.exe:
    [2026-11-12_182635Z_sandbox-windows_81db6ec-2](../../HistoryTest/runs/2026-11-12_182635Z_sandbox-windows_81db6ec-2/RUN.md) (partial: everything passes, `TestJobCannotEndAProtectedRunner`
    included, but `TestOpenLogFile`); elevated [2026-11-12_182635Z_sandbox-windows_81db6ec](../../HistoryTest/runs/2026-11-12_182635Z_sandbox-windows_81db6ec/RUN.md) (fail, the same two
    tests as on 733ca156).
  - on 310b9f0c, the head of PR #441: medium integrity [2026-11-12_182635Z_sandbox-windows_310b9f0-2](../../HistoryTest/runs/2026-11-12_182635Z_sandbox-windows_310b9f0-2/RUN.md) and
    elevated [2026-11-12_182635Z_sandbox-windows_310b9f0](../../HistoryTest/runs/2026-11-12_182635Z_sandbox-windows_310b9f0/RUN.md), **pass** in `internal/sandbox`, `cmd/p2psandbox`,
    `internal/composebroker` and `internal/webrunner` (skips: `TestKillAllReapsAndClearsLowStores`, which is never run
    on a desktop, the Docker engine tests and, on Windows, `TestBrowseCommandLine`; elevated, the protection test
    skips by design).
- After merging main's go line 1.27.0 (Go 1.27 GODEBUG defaults) into PR #441, cloud vet, build, test compile for
  Windows and Linux tests, no DefaultGODEBUG overrides left in `p2psandbox.exe`:
  [2026-11-12_183033Z_sandbox-windows_310b9f0](../../HistoryTest/runs/2026-11-12_183033Z_sandbox-windows_310b9f0/RUN.md)
  (pass, 14 checks).
- A job's variables stay with its command (2026-12-22): Go tests on Linux with the race detector and as a Windows program
  under Wine, both Windows programs together, and 20 deliberate changes in the Go code that a test noticed:
  [2026-12-22_184220Z_sandbox-job-env_be37089](../../HistoryTest/runs/2026-12-22_184220Z_sandbox-job-env_be37089/RUN.md)
  (pass; Wine is not Windows, nine tests are left for a Windows computer).
- Earlier runs of the Linux runner are in [HistoryTest/README.md](../../HistoryTest/README.md) (areas `sandbox`,
  `sandbox-confine` and `sandbox-sessions`).

- [HistoryTest/runs/2026-12-26_135335Z_sandbox-label_303b039](../../HistoryTest/runs/2026-12-26_135335Z_sandbox-label_303b039/RUN.md): 2026-12-26, the message for a missing folder right (Linux, and under Wine, which is not Windows).
