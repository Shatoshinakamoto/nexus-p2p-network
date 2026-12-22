# Built-in native sandbox (`p2p-nativebox`, no Docker, no VM)

Status: ADR-057 accepted 2026-12-06 (N1–N5 answered by the maintainer). Built: NB1 the Linux backend
`linux-native`, NB2 the runner and gateway wiring, NB3 the Windows backend `windows-mxc`, NB4 the desktop app's
Built-in engine. Follow-ups built 2026-12-06: the `linux.backends` flow key and installers that ship the programs.
NB5 toolchain packs built 2026-12-07 ([toolchain-packs.md](toolchain-packs.md)). NB7 web tools on Linux built
2026-12-07 ([native-web-tools.md](native-web-tools.md): brokered runner by default, off, or an INSECURE unsandboxed
opt-in). Open: NB6 macOS (Seatbelt), web tools on Windows, and the desktop side of public opt-in. Decision: [ADR-057](../DECISIONS.md#adr-057--built-in-native-sandbox-own-helper-per-os-backends-no-vm).

## 1. Overview

The all-in-one volunteer setup runs every job step inside a sandbox container, so it needs Docker or Podman. Many
low-end computers have neither, and a VM costs more memory than they have. The built-in native sandbox gives those
computers the same flow with kernel features an ordinary user can turn on for their own processes:

| OS | Backend | What confines a step |
|---|---|---|
| Linux | `linux-native` | Landlock (files, TCP), seccomp-BPF (no sockets, ptrace, io_uring, namespaces), best-effort user/net/IPC/mount namespaces, rlimits, subreaper |
| Windows 11 | `windows-mxc` | Microsoft MXC ProcessContainer (`mxc-sdk` 1.2.0, tier `base-container`): file allow-lists, deny-all network, job-object UI limits |
| macOS | none yet | NB6 (Seatbelt), when a Mac can test it |

The runner (`p2psandbox`), the Go node and the gateway are unchanged in how they talk; only how a step is started
changes. The gateway sees the runner as `isolation: "host-os"` with backend `linux-native` or `windows-mxc`, so it
sends code only when the operator set `GATEWAY_ACCEPT_HOST_RUNNERS=true` (ADR-028).

## 2. How it works

```mermaid
flowchart LR
  GW[gateway] -- signed commands --> N[Go node<br/>p2pnode]
  N -- Unix socket (Linux) / loopback TCP (Windows) --> R[p2psandbox<br/>backend linux-native / windows-mxc]
  R -- "exec ... -- argv (Linux)" --> NB[p2p-nativebox]
  R -- "run, JSON on stdin (Windows)" --> NB
  NB -- Landlock + seccomp + ns, then execve --> J[job step]
  NB -- MXC ProcessContainer spawn --> J
```

- **Linux.** For every step the runner starts `p2p-nativebox exec --workspace <ws> --read <root>... --mem-mb ...
  -- <program> <argv>`. The helper closes inherited descriptors, tries new user/network/IPC/mount namespaces
  (private `/tmp` and `/dev/shm` when allowed), sets rlimits, applies Landlock (read/exec beneath the read roots and
  the workspace, write only in the workspace; on newer kernels no TCP bind/connect, no abstract sockets, no signals
  out) and seccomp (no new sockets except socketpair, no ptrace/process_vm, no unshare/setns/clone of namespaces, no
  io_uring, bpf, keyrings, perf, mount), then `execve`s the program in place: same PID, stdio and process group, so
  the runner's timeouts, sessions and kills work as in the container. The runner is a child subreaper, so double
  forks cannot escape the kill.
- **Windows.** The runner sends the same JSON contract as `p2p-winbox-codex` (version 1) to `p2p-nativebox run`.
  The helper turns it into an MXC request: read-write = the job's workspace, read-only = the read roots plus the
  program's folder, egress/ingress/host-loopback Deny, every MXC UI limit except the Win32k block (see section 6), an environment built from scratch
  (system variables, then the job's, then `LOCALAPPDATA`/`TEMP`/`TMP` pointing into the workspace because MXC
  refuses to start without `LOCALAPPDATA`), and a wall-clock timeout. Output is read with a byte cap. The helper itself
  runs with an allow-list of the runner's own variables, in its own folder; its messages go to the runner's log file
  ([Job environment](sandbox-runner.md#job-environment), since 2026-12-22).
- **Start-up proof (fail closed).** Before serving, the runner proves the sandbox end to end and exits 2 if any
  check fails: Linux `p2p-nativebox probe` (outside write, outside read, socket, ptrace, namespace creation all
  refused); Windows `p2p-nativebox check` plus probe jobs (a sibling secret cannot be read or written, loopback
  connect fails).
- **Platform record.** The runner reports `os.family` and `arch` from the Go runtime (`image.name`
  `p2p-sandbox-native` on Linux, `p2p-sandbox-windows` on Windows). Host toolchains are not advertised (N2: host
  tools are opt-in); installed toolchain packs are listed as `toolchains` ([toolchain-packs.md](toolchain-packs.md)).
- **Desktop app (NB4).** Setup shows a **Built-in sandbox** panel when Docker is missing (or on request). It reads
  a gateway join file, writes `builtin/node.json` (loopback Ollama only, `allow_pull`, `serve_master` and
  `serve_public_network` off, the gateway's certificate pin), and starts `p2psandbox` then `p2pnode` as hidden,
  below-normal-priority child processes. `Auto` picks Docker when it is installed and the computer meets its
  minimum, else Built-in (N5).

## 3. How it is secure

Threat model: job code is untrusted (from the gateway's users or a model). Assets: the volunteer's files, keys,
other processes, the local network and the machine's resources.

| Threat | Control | Reference |
|---|---|---|
| Read the user's files or keys | Landlock / MXC allow-list: reads only in the read roots and the workspace; `$HOME` and other users' data are not read roots | CWE-284, NIST AC-3, AC-6 |
| Write outside the job | Writes only in the workspace (Landlock / MXC readwrite path) | CWE-284, CWE-732 |
| Reach the network, the gateway or Ollama | seccomp bans new sockets, empty network namespace, Landlock TCP rules; MXC egress, ingress and host loopback Deny | CWE-918, NIST SC-7 |
| Attack other processes | seccomp bans ptrace and process_vm_*; Landlock signal scoping; no_new_privs | CWE-269 |
| Kernel attack surface | seccomp bans io_uring, bpf, keyrings, perf, user namespaces for the job | NIST SC-39 |
| Escape the kill | subreaper, process-group kill, RLIMIT_NPROC on top of the user's running count | CWE-400, NIST SC-5 |
| Exhaust memory or disk | RLIMIT_AS (`P2P_SANDBOX_MAX_JOB_MEMORY_MB`), FSIZE, NOFILE, CPU, plus the runner's workspace caps | CWE-770 |
| Sandbox silently missing | start-up proof; `P2P_SANDBOX_CONFINE=require`; helper exits 126 before exec on any failure | NIST SI-6, CWE-636 |
| Helper swapped | `P2P_SANDBOX_NATIVEBOX` must be absolute, named `p2p-nativebox`, not group/other-writable | CWE-426, CWE-732 |
| Code sent to a desktop without consent | `isolation: host-os` → needs `GATEWAY_ACCEPT_HOST_RUNNERS`; public code also needs `GATEWAY_PUBLIC_HOST_CODE` (N3) | NIST AC-4 |
| Telemetry from MXC | `MXC_TELEMETRY_COMPONENT_PATH=""` in `.cargo/config.toml`, so release builds do not embed Microsoft's telemetry component (build prints `MXC_BUILD_REQUIRED_COLLECTION_ELIGIBLE=0`) | NIST SA-9, privacy |

Formal compliance needs an assessment; following these controls does not by itself make a system compliant.

## 4. How to use it

**Desktop app.** An installer built with `release_app.py build --native-bin` ships the three programs as the
resource folder `native-bin/` with a `SHA256SUMS` list ([commands/native-bin.md](../commands/native-bin.md)). The
Setup page's status check (and **Start**) copies them into the setup's `native-bin/` after checking every hash,
while the engine is stopped. An app update replaces the programs an earlier install copied; a program the person put
there themselves is kept. Without such an installer, build `p2pnode` and `p2psandbox`
(`go build ./cmd/p2pnode ./cmd/p2psandbox` in `P2P-AI-Nodes/Go`) and `p2p-nativebox` (below), or run
`python3 -I scripts/native_bin.py build --out <folder>`, and copy them into
`native-bin/` of the app's setup folder (`%APPDATA%\P2P-AI\deploy\volunteer\native-bin` on Windows,
`~/.p2p-ai/deploy/volunteer/native-bin` on Linux; `.exe` names on Windows). Then open Setup. Without Docker the Built-in sandbox panel is shown; otherwise press **Use the built-in
sandbox instead of Docker**. Pick the gateway's join file, a node name, role (`both` or `tools`) and models, press
**Join**, then **Start**. **Check again** refreshes the status; **Stop** ends both programs.

**By hand (Linux, as a non-root user):**

```sh
cd P2P-AI-Nodes/nativebox && cargo build --release --locked
export P2P_SANDBOX_BACKEND=linux-native
export P2P_SANDBOX_NATIVEBOX="$PWD/target/release/p2p-nativebox"
export P2P_SANDBOX_GATEWAY_ID=my-gateway P2P_SANDBOX_GATEWAY_PUBKEY_FILE=/path/gateway_public_key_hex
export P2P_SANDBOX_WORK_DIR="$HOME/.p2p-ai/builtin/runner-work" P2P_SANDBOX_SOCKET="$HOME/.p2p-ai/builtin/run/sandbox.sock"
export P2P_SANDBOX_CONFINE=require
p2psandbox            # then start p2pnode with "sandbox_socket" set to the same path
```

On Windows build with `cargo +stable-x86_64-pc-windows-msvc build --release --locked` after `vcvars64.bat`, set
`P2P_SANDBOX_BACKEND=windows-mxc`, `P2P_SANDBOX_NATIVEBOX=<abs path>\p2p-nativebox.exe` and
`P2P_SANDBOX_LISTEN=127.0.0.1:<port>`, and give the node `"sandbox_addr": "127.0.0.1:<port>"`.

The gateway must run with `GATEWAY_ACCEPT_HOST_RUNNERS=true`. A flow file may narrow Windows copies with
`windows: {backends: [windows-mxc]}`. All variables: [commands/p2psandbox.md](../commands/p2psandbox.md), helper:
[commands/p2p-nativebox.md](../commands/p2p-nativebox.md), end-to-end check:
[commands/native-sandbox-e2e.md](../commands/native-sandbox-e2e.md).

## 5. Dependencies

Checked 2026-12-06 with OSV (`osv-scanner` on `P2P-AI-Nodes/nativebox/Cargo.lock`, 170 crates) and RustSec.

| Name | Version | Purpose | CVE status |
|---|---|---|---|
| landlock | =0.4.8 | Landlock rulesets with ABI fallback | none known |
| seccompiler | =0.5.0 | seccomp-BPF compiler (Firecracker) | none known |
| libc | =0.2.191 | syscalls | none known |
| serde / serde_json | =1.0.229 / =1.0.154 | contract and report JSON | none known |
| base64 | =0.22.1 | contract byte fields | none known |
| mxc-sdk (Windows only) | =1.2.0 (MIT) | MXC ProcessContainer | none known; preview-grade, pinned |
| chrono (via mxc-sdk) | 0.4.45 | MXC internals | RUSTSEC-2026-0543 unmaintained, no CVE — accepted risk ([SECURITY-LOG](../SECURITY-LOG.md)) |

No bubblewrap is shipped (Codex's vendored bwrap 0.11.2 has CVE-2026-87766). The seccomp layout follows OpenAI
Codex's `linux-sandbox` (Apache-2.0), credited in `NOTICE`.

## 6. Limitations & known risks

- **Linux:** `/proc` is readable (other processes' command lines and some details are visible; ptrace is blocked).
  No cgroups: memory is per process (RLIMIT_AS), not per job tree. Landlock may be `partial` on older kernels (the
  probe still requires write and read confinement); namespaces are best effort (Ubuntu 24.04's AppArmor rule blocks
  them; seccomp still blocks the network). Jobs run as the desktop user's UID, so a kernel bug is the boundary.
- **Windows:** Win32k system calls are allowed (MXC's `disable` off): with them blocked PowerShell, git, node and
  whoami do not start. A job can therefore show a window on the desktop and reaches the Win32k kernel surface;
  clipboard, input injection, outside handles, atoms, desktop switching, logoff and settings stay blocked.
- **Windows:** needs Windows 11 with the MXC base-container API; MXC is new (preview-grade). Programs on `PATH`
  outside the read roots (for example a per-user Python) do not start; install the toolchain packs instead
  ([toolchain-packs.md](toolchain-packs.md)).
- **Packaging:** only installers built with `--native-bin` carry the programs; the folder is built on the target OS
  (a Linux installer's programs on Linux or WSL). The installer's own signature covers them only through the
  release's signed SHA256SUMS; the app checks the shipped list, not a separate signature.
- **Scope:** node mode only (no gateway mode in the desktop's Built-in engine), no macOS, no
  universal copy (`P2P_SANDBOX_COPY_KIND=universal` needs the container backend). `linux.backends` (and
  `GATEWAY_FLOW_LINUX_BACKENDS`) decides whether a Linux copy may go to a native runner; the default allows both and
  prefers the container runner.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Runner exits 2 "refusing to run as root" | Run as an ordinary user. |
| Runner exits 2 "P2P_SANDBOX_NATIVEBOX must not be writable by group or others" | `chmod 755` the helper (Linux) or keep it in a user-only folder. |
| Gateway log "invalid sandbox record (sandbox.backend linux-native is only for Linux runners)" | Runner older than f0826153 sent no platform record; update, or set `P2P_SANDBOX_PLATFORM` to a record file. |
| Tools answer `tool_unavailable` "no sandbox runner that takes workspace snapshots" | The runner record was refused (see above) or the node has no `sandbox_socket`/`sandbox_addr`. |
| Sync answers 503 "still being probed" | Normal for a few seconds after attach; retry. |
| Windows: "missing the required variable(s): LOCALAPPDATA" | Helper older than ab7ec5b5; rebuild. |
| Windows build: "could not locate rc.exe" | Build with the MSVC toolchain after `vcvars64.bat`, not `x86_64-pc-windows-gnu`. |

## 8. Test evidence

- Linux end-to-end, gateway + Go node + `p2psandbox linux-native`, 10/10: `HistoryTest/runs/2026-12-06_124852Z_native-sandbox_f082615`
  (the earlier `..._124837Z_...` is marked invalid: harness error).
- Go sandbox native tests (non-root) + `cmd/p2psandbox`: `HistoryTest/runs/2026-12-06_124906Z_node-go_f082615`.
- `p2p-nativebox` unit tests (Linux) 21/21: `HistoryTest/runs/2026-12-06_124906Z_nativebox_f082615`.
- Gateway flow + gateway packages: `HistoryTest/runs/2026-12-06_124921Z_gateway_f082615`.
- Follow-ups (linux.backends, installer-shipped programs): `HistoryTest/runs/2026-12-06_201531Z_gateway_ab1f199`,
  `..._201737Z_desktop_ab1f199`, `..._201742Z_release_ab1f199`, `..._201746Z_desktop_ab1f199`; re-checked on main after PR 663: `HistoryTest/runs/2026-12-07_065304Z_native-sandbox_bb7164b` (pass). Not yet run: an
  installer built with `--native-bin` on the PC (Windows) and a click-through of the copy on first start.
- Toolchain packs (NB5): `HistoryTest/runs/2026-12-07_070851Z_native-sandbox_c20119e` (unit and wiring) and
  `HistoryTest/runs/2026-12-07_072851Z_native-sandbox_ab1732a` (Linux end to end with the real Node.js pack, 14/14).
- Web tools (NB7): `HistoryTest/runs/2026-12-07_080857Z_native-web_f4ea4a3` (brokered, 13/13),
  `HistoryTest/runs/2026-12-07_080912Z_native-web_f4ea4a3` (unsandboxed with both opt-ins, 13/13),
  `HistoryTest/runs/2026-12-07_081321Z_native-web_f21b8fc` (unit and component checks, pass).
- Windows PC (NB3): cargo 21/21, Go MXC tests 8/8, runner `--check` ok: `HistoryTest/runs/2026-12-06_123416Z_nativebox_ab7ec5b`.
- Windows PC end-to-end, gateway + Go node + `p2psandbox windows-mxc`, 10/10: `HistoryTest/runs/2026-12-06_130107Z_native-sandbox_edf8354`.
  Earlier PC runs that failed and led to fixes: `..._125410Z_native-sandbox_9a7d2ea` (gateway default ceiling lacked
  `windows-mxc`), `..._125800Z_native-sandbox_f193298` and `..._130500Z_nativebox_f193298` (Win32k block stopped
  PowerShell, git, node); after the fix all 8 tools start: `..._130155Z_nativebox_edf8354`.
- Windows PC MXC spike 6/6: `HistoryTest/runs/2026-12-06_122702Z_nativebox_f082615`.
