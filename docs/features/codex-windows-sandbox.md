# Codex Windows sandbox backend (`p2p-winbox-codex`)

Status: ADR-036 accepted 2026-11-30. Built: C1 the helper program and C3 the Windows sandbox runner's
`codex-elevated` backend (`P2P_SANDBOX_BACKEND`, [commands/p2psandbox.md](../commands/p2psandbox.md)). C5 (setup,
remove and runner buttons in the desktop app) built 2026-11-30 with ADR-037 P2 (`setup.sh --windows-jobs
codex-elevated`, [desktop-config-gateway-sandbox.md](desktop-config-gateway-sandbox.md) section 2.3). Open: C2 the
IDE's runner picker, C4 TandemForge's host runner. Decision and research: [ADR-036](../DECISIONS.md#adr-036--openai-codexs-windows-sandbox-as-an-opt-in-windows-backend-through-one-helper-program).

## 1. Overview

OpenAI publishes the Windows sandbox its Codex CLI uses as open-source Rust (crate `codex-windows-sandbox` in
[openai/codex](https://github.com/openai/codex), Apache-2.0). P2P-AI uses it as an **opt-in Windows backend**
next to our own AppContainer sandboxes. It adds two things we did not have:

- **`codex-elevated`**: commands run as a separate local Windows account whose network is blocked by Windows
  Firewall and WFP filters (Codex's, plus P2P-AI's own block of every connect, loopback included), with read and
  write ACLs. The user's own profile (keys, tokens, browser data) is out
  of reach, and normal developer tools (npm, cargo, go, git) work, which AppContainer often breaks.
- **`codex-restricted`**: a write-restricted token of the user, with no admin setup. Writes are limited; reads
  and network are **not** limited by the OS. Only for commands a person starts.

All our Windows runners will call one helper program, `p2p-winbox-codex.exe`, instead of linking Codex's Rust
code: the Go node cannot link Rust, and Codex's API is internal and changes every week, so one pinned helper with
our own small contract keeps that churn in one place.

## 2. How it works

```mermaid
flowchart LR
  R[P2P-AI runner<br/>Go node / IDE / TandemForge] -- JSON request on stdin --> H[p2p-winbox-codex.exe]
  H -- checks: contract.rs --> H
  H -- codex-elevated --> CR[codex-command-runner.exe<br/>as CodexSandboxOffline]
  H -- codex-restricted --> RT[restricted token<br/>of the calling user]
  CR --> C[command]
  RT --> C
  H -- JSON result on stdout --> R
  S[codex-windows-sandbox-setup.exe] -. one-time, UAC .-> A[(sandbox accounts,<br/>firewall + WFP rules, ACLs)]
  NB["p2p-winbox-codex --install-netblock"] -. setup, UAC .-> W[(P2P-AI WFP block:<br/>all connects and accepts<br/>of the sandbox account)]
```

Files (source in `P2P-AI-Nodes/winbox-codex/`):

| Part | What it does |
|---|---|
| `src/contract.rs` | Parses and checks the request (no Windows code; tests run everywhere) and builds the result |
| `src/run_windows.rs` | Maps a checked request to the Codex library: a workspace-write, offline `PermissionProfile`, then the elevated or restricted capture call |
| `src/main.rs` | Entry point: serve one request, `--check`, `--setup`, `--uninstall --yes`, `--version` |
| `testdata/env-names.json` | One list of environment names for the tests of this program and of the runner (`internal/sandbox/jobenv.go`), so that both apply the same rule |
| `vendor/codex/` | Codex's command runner and setup programs copied unchanged from the pinned tag (they are bin targets, not library code, so we build them here; the library looks for them beside our program) |
| `build.rs` | Embeds Codex's `asInvoker` manifest into the setup program, as Codex's own build does |
| `Cargo.toml`, `Cargo.lock` | Own workspace and lockfile; Codex crates pinned to tag `rust-v0.172.0` (commit `3d86e43b`) |

The library's state lives in `%LOCALAPPDATA%\P2P-AI\winbox-codex` (its "home": account records, DPAPI-protected
passwords, logs, a copy of the runner). The three programs ship together in one folder.

How it works with the universal sandbox (ADR-035, agreed with that work on 2026-11-30): a Windows node reports
`sandbox.backend` (`vm`, `appcontainer`, `codex-elevated`, `codex-restricted`) and `sandbox.backends` (every
backend it can serve, from `p2p-winbox-codex --check`) next to `sandbox.isolation`. A desktop Windows node using
`appcontainer` or `codex-*` reports isolation `host-os`, so the existing `GATEWAY_ACCEPT_HOST_RUNNERS` gate still
applies; the VM reports `container` and `vm`. The flow file narrows the choice with a top-level
`windows: {backends: [...]}` under the gateway ceiling `GATEWAY_FLOW_WINDOWS_BACKENDS` (default
`vm,appcontainer,codex-elevated`) and the owner setting `windows_backends`. If no allowed backend is online the
run answers `no_capacity`; it never falls back to a weaker backend.

## 3. How it is secure

Threat model: the command (and most request fields) come from a model or a gateway job and are untrusted; the
runner that calls the helper is a local P2P-AI process; the person at the keyboard owns the machine.

| Threat | Control | Standard |
|---|---|---|
| Command reads the user's files or secrets | `codex-elevated` runs it as another account; reads limited to Windows' folders, `read_roots`, the writable roots and the program's folder; `deny_read` gets deny ACEs | NIST AC-3, AC-6; CWE-200 |
| Command reaches the network | Offline only: the sandbox account is blocked by Windows Firewall and WFP filters; `network: true` is refused | NIST SC-7; CWE-918 |
| Command reaches a service on 127.0.0.1 (Ollama, gateway, desktop apps) | Codex's firewall loopback rules did not stop it (PC, 2026-11-30), so P2P-AI adds its own WFP filters that block every connect and accept of the sandbox account, as a hard block in the top sublayer; the runner's start-up proof refuses `codex-elevated` while a loopback connect succeeds | NIST SC-7, AC-4, SI-6; CWE-284 |
| Command writes outside the project | Write ACLs only on `writable_roots`; `.git` and `.codex` inside them stay read-only (Codex rule); a drive root is refused as a writable root; the Windows runner refuses to start when its work root lets Everyone write (sibling-write probe) | NIST AC-6; CWE-732 |
| Weak backend used for model work | `codex-restricted` is refused for `origin: "model"`; the gateway refuses it for agent runs, workspace tools, MCP exec, public and master origins | NIST AC-6 |
| Path tricks | Only `X:\` absolute paths; no `..`, UNC, `\\?\`, `\\.\`, alternate data streams, trailing dots or spaces; `cwd` must be inside a writable root | CWE-22, CWE-41, CWE-73 |
| Argument injection through `cmd.exe` | Only `.exe` programs; `.bat`/`.cmd` refused | CWE-78, CWE-88 |
| Environment tricks | Name allow-list; `CODEX_HOME`, `COMSPEC`, `PATHEXT`, `SystemRoot`, `windir`, `__COMPAT_LAYER`, symbol paths refused; NUL refused | CWE-426, CWE-427, CWE-454 |
| A job's variables change the settings of the sandbox | No request can set anything: the settings are fixed in the program. Names that the library could take for settings of its own are left out of the command's environment, and the library is then asked what it would read from the rest; anything but the fixed offline settings stops the run. The helper also removes such names from its own environment when it starts, and the runner gives it none (since 2026-12-22) | CWE-15, CWE-454, NIST CM-6, CM-7 |
| Resource exhaustion | Request ≤ 1 MiB, ≤ 256 args, ≤ 128 env entries, ≤ 16 paths per list; wall time 1 s to 1 day; output cap ≤ 64 MiB per stream | CWE-400, CWE-770 |
| A job shows a UAC prompt | Elevated runs need `--setup` done first, else `setup_required`; only `--setup` starts the elevated setup. Checked before every run (since 2026-12-22): the setup's records, the settings stored with them, and that both accounts exist, are not disabled and have no expired password. One case is left, see section 6 | CWE-250, NIST AC-6 |
| Error text leaks local paths | Library errors go to stderr; the JSON carries a fixed message. The runner writes that text to its own log file, without the step's command, and never into the job's result (since 2026-12-22; before, it was part of the step's stderr) | CWE-209, CWE-532 |
| Unknown or loosened settings | `deny_unknown_fields`, a fixed contract version, stable refusal codes (fail closed) | NIST SI-10 |
| Supply chain | Codex pinned by tag and commit, own `Cargo.lock`, unchanged copies of Codex files with a header, OSV scan recorded | NIST SSDF PS.3, SR-3 |

Writing code that follows these controls does not by itself make the helper STIG- or NIST-compliant; that needs a
formal assessment.

## 4. How to use it

Build (Windows, Rust 1.85 or newer with the MSVC toolchain, as the normal user):

```bat
cd P2P-AI-Nodes\winbox-codex
cargo build --locked --release --bins
rem target\release\ now holds p2p-winbox-codex.exe, codex-command-runner.exe, codex-windows-sandbox-setup.exe
```

**Long paths (found on Windows 2026-12-26).** cargo checks out the whole Codex repository, and its longest file name needs 239
characters below cargo's own folder. Windows stops at 260, so the build fails before it compiles anything when that folder's
path is longer than 20 characters, which `C:\Users\<name>\.cargo` nearly always is. Before the first build, do one of these:

- `git config --global core.longpaths true`. cargo's own git library reads it, and it needs no administrator. It holds for
  every repository of your account; `git config --global --unset core.longpaths` takes it back. Recommended by a Cargo
  maintainer ([rust-lang/cargo#7986](https://github.com/rust-lang/cargo/issues/7986)); checked on Windows with
  this build on 2026-12-26: `cargo fetch` succeeds with a longer cargo folder.
- Set `CARGO_HOME` to a folder with a path of at most 20 characters, for this window only. SECURITY: other accounts of the
  computer can often write to a new folder directly under `C:\`, and cargo builds what lies there. Use one that only your
  account can change (CWE-732).

One-time setup for `codex-elevated` (shows a UAC prompt), then check:

```bat
target\release\p2p-winbox-codex.exe --setup
target\release\p2p-winbox-codex.exe --check
```

Run one command (the request format is in [commands/p2p-winbox-codex.md](../commands/p2p-winbox-codex.md)):

```bat
type request.json | target\release\p2p-winbox-codex.exe
```

Remove everything setup created (administrator prompt; also turns off an installed Codex CLI's own elevated
sandbox, see section 6): `p2p-winbox-codex.exe --uninstall --yes`.

### Connecting a node to the Windows runner (added 2026-11-30)

The Windows runner (`p2psandbox.exe` with `P2P_SANDBOX_BACKEND=codex-elevated`) listens on TCP, by default
`127.0.0.1:7400`, and never on the LAN. A node reaches it one of two ways:

```mermaid
flowchart LR
  subgraph Host["Windows computer"]
    R["p2psandbox.exe\n127.0.0.1:7400\ncodex-elevated"]
    N1["native Go node\nsandbox_addr"] -- "TCP, loopback" --> R
    subgraph DD["Docker Desktop"]
      N2["p2p-node-windows-host\n(gw_internal only)"] -- "Unix socket\nwindows_host_sock" --> B["windows-host-bridge\n(p2pegress socket mode)"]
    end
    B -- "host.docker.internal:7400\n(Docker Desktop forwards to loopback)" --> R
  end
```

1. **Native node on the same computer** (the node is not in a container): set `"sandbox_addr": "127.0.0.1:7400"`
   in the Go node's `config.json` instead of `sandbox_socket`. The node accepts only `127.0.0.1` with a port from
   1024 to 65535 and refuses both settings together ([sandbox-runner.md](sandbox-runner.md)).
2. **Node in the volunteer stack on Docker Desktop** (recommended): in the desktop app choose "Windows jobs run in:
   This computer, Codex sandbox", Set up, then use "Windows jobs on this computer" (Set up the Codex sandbox once,
   Start runner); the programs go in the setup folder's `winbox-bin/`. From a shell: `setup.sh --windows-jobs
   codex-elevated`, start the runner as below, and `docker compose up -d`. By hand: add the overlay
   `compose.windows-host.yml` (and `compose.windows-host-remote.yml` with a remote gateway) to `COMPOSE_FILE` in
   `deploy/volunteer/.env` and run `docker compose up -d`. A second node, `<name>-winhost`, joins the gateway and
   serves Windows jobs through the bridge. Settings: "Windows host runner overlay" in
   [volunteer-compose.md](../configuration/volunteer-compose.md).

Start the runner (normal user, after `--setup`), with the gateway's public key and a user-only work folder:

```powershell
$env:P2P_SANDBOX_GATEWAY_ID = '<gateway id>'
$env:P2P_SANDBOX_GATEWAY_PUBKEY_FILE = 'C:\path\to\gateway_public_key_hex'
$env:P2P_SANDBOX_BACKEND = 'codex-elevated'
$env:P2P_SANDBOX_CODEX_HELPER = 'C:\path\to\p2p-winbox-codex.exe'
$env:P2P_SANDBOX_WORK_DIR = "$env:LOCALAPPDATA\P2P-AI\codex-work"
$env:P2P_SANDBOX_LISTEN = '127.0.0.1:7400'
p2psandbox.exe
```

The helper gives every command the Windows system variables it needs (`SystemRoot`, `windir`, `ComSpec`, the
`Program Files` folders, a fixed `PATHEXT`, `OS`, `PROCESSOR_ARCHITECTURE`, `NUMBER_OF_PROCESSORS`); without
`SystemRoot`, PowerShell fails to load. Paths are checked and the processor values allow-listed; a request's own
entry of the same name is replaced ([commands/p2p-winbox-codex.md](../commands/p2p-winbox-codex.md)).

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `codex-windows-sandbox`, `codex-protocol`, `codex-utils-absolute-path`, `codex-utils-pty`, `codex-utils-process` | git tag `rust-v0.172.0` (`3d86e43b`) | The sandbox library and the types it takes | Apache-2.0; no published advisories for Codex itself (OSV, 2026-11-30) |
| `tungstenite`, `tokio-tungstenite` | OpenAI forks, pinned by commit (`[patch.crates-io]`) | Needed only so the Codex crates resolve (a `proxy` feature only the forks have) | Same commits as Codex's own workspace |
| `serde` 1.0.228+, `serde_json` 1.0.149+, `base64` 0.22.1 | lockfile | Request and result | No advisories (OSV, 2026-11-30) |
| `anyhow`, `tokio` 1.53.3+, `windows-sys` 0.61 | lockfile | Used by the copied runner | tokio pinned at a fixed version for RUSTSEC-2026-0386 |

Full scan of `Cargo.lock` (664 crates.io packages, all targets) against OSV.dev on 2026-11-30: advisories remain
only in crates the Codex crates pull in for features the helper never uses (telemetry, the network proxy's DNS
resolver, the exec-policy parser), and every fix needs a major version that only a Codex release can take:
hickory-proto/hickory-resolver 0.25.2 (DNSSEC and DNS parsing issues, fixed in 0.26.x), heapless 0.7.17
(RUSTSEC-2026-0574 to -0582, fixed in 0.9.4), opentelemetry_sdk 0.31.0 (CVE-2026-48504, fixed in 0.32.1), plus
"unmaintained" notices for chrono, atomic-polyfill, derivative, fxhash and paste. None is in the CISA KEV catalogue
per OSV; EPSS was not looked up. Recorded as an accepted risk in [SECURITY-LOG.md](../SECURITY-LOG.md). Licences of
the Windows dependency graph (551 packages): MIT/Apache-2.0 family, BSD, ISC, Zlib, Unicode-3.0, BSL-1.0, CC0,
CDLA-Permissive-2.0 (webpki-roots) and one MPL-2.0 (option-ext, used unmodified); no GPL.

## 6. Limitations & known risks

- `codex-restricted` does not limit reads or network; it is for a person's own commands only.
- Writes are blocked only where Everyone cannot write. Codex's write-restricted tokens (both levels) list `Everyone`
  and the logon SID as restricting SIDs, so a folder whose ACL lets Everyone write (check with `icacls`) stays
  writable inside the sandbox. User-profile folders are safe. Keep work folders and anything valuable out of
  Everyone-writable folders; the Windows runner checks its own work root at start-up.
- A writable root that grants the user only through `OWNER RIGHTS` and has no inherited entries (Python 3.13+
  `tempfile.mkdtemp` makes such folders on Windows) cannot be written under `codex-restricted`: the command gets
  "Access is denied". Create workspace folders normally (`os.makedirs`, `mkdir`, Go's `os.MkdirAll`).
- Elevated setup changes the machine: local accounts `CodexSandboxOffline`/`CodexSandboxOnline`, firewall and WFP
  rules, ACL entries on the read and write roots. These names are shared with an installed OpenAI Codex CLI on the
  same machine, so `--uninstall` also removes Codex's own setup.
- `codex-elevated` reads are "what any local account can read": the user's profile is protected, but world-readable
  folders elsewhere on the disk are visible. Use `deny_read` for anything sensitive outside the profile.
- The library holds the output in memory before the helper cuts it. Since 2026-12-07 a memory guard (`memguard.rs`)
  ends the command once the helper's private bytes grew past 4 x `max_output_bytes` + 128 MiB (at most 384 MiB with
  the largest cap), checked every 50 ms, and reports `output_limited: true`, exit code 125; a very fast writer can add
  up to 50 ms of output beyond the bound. A command that prints far more than its cap is therefore stopped, not run
  to the end with its output cut. Not yet run on the Windows PC (Linux unit tests and a Windows compile check only).
- Read-root ACL grants made by the library stay after the run (Codex reuses them); `--uninstall` removes the
  accounts they name.
- The container bridge (`compose.windows-host.yml`) needs Docker Desktop: it relies on Docker Desktop forwarding
  `host.docker.internal` to the host's loopback services. Podman on Hyper-V does not, so the overlay does not work
  there yet; use a native node with `sandbox_addr` instead.
- Any local process of the same user could take the runner's loopback port first if the runner is not running.
  It still cannot run jobs (the node would talk to it, but the runner's answer carries nothing the gateway trusts
  and the gateway signs every job), but jobs would fail. Start the runner before the node.
- `TODO(security)`: when another program changes the password of the sandbox accounts, the library finds out only when it
  signs in, and then repairs its setup, which shows a UAC prompt. An installed OpenAI Codex CLI does this when it sets up
  its own elevated sandbox, because the accounts are shared (above). A job cannot bring it about: it does not know the
  password and cannot make the library sign in with another one. If a prompt appears that you did not start, decline it and
  run `p2p-winbox-codex --setup` yourself.
- The library keeps a log of its own in `%LOCALAPPDATA%\P2P-AI\winbox-codex\.sandbox\sandbox.<date>.log`, one file a day,
  at most 90, with the first 200 bytes of every command line. It stays on this computer; delete the files when you do not
  want them.
- The Codex API is internal; every tag bump may need code changes here, a fresh copy of `vendor/codex/`, the PC
  tests and the dependency scan again.

## 7. Troubleshooting

| Result | Meaning and fix |
|---|---|
| The build stops with a path or file name that is too long | See "Long paths" in section 4 |
| `setup_required` | Run `p2p-winbox-codex --setup` once and accept the UAC prompt. Also the answer when the setup was changed since: other settings stored with it than this version uses, or an account that is missing, disabled or has an expired password |
| `backend_refused` | `codex-restricted` was asked for model work; use `codex-elevated` |
| `bad_program` | Give the absolute path of an `.exe`; run `npm` as `node.exe npm-cli.js` |
| `bad_path` | A path is relative, a UNC/device path, has `..`, or `cwd` is outside `writable_roots` |
| `sandbox_failed` | The library failed; the reason is on the helper's stderr. `p2psandbox` writes it to the file in `P2P_SANDBOX_LOG_FILE`; without that setting it is dropped |
| `unsupported_os` | The helper only works on Windows |
| "Access is denied" writing inside the workspace | The workspace folder is owner-only (`OWNER RIGHTS`, no inherited entries, e.g. from Python's `mkdtemp`); create it normally |
| Node: "sandbox_addr must be 127.0.0.1:<port>" | Only loopback with a port from 1024 to 65535 is accepted; use `sandbox_socket` for a Unix socket, not both |
| Run probe "mismatch", PowerShell "8009001d" in the runner log | An older helper without the system variables; rebuild `p2p-winbox-codex.exe` |
| `p2p-node-windows-host` reports no sandbox | Start the runner on the host first and check `P2P_WINDOWS_HOST_RUNNER_PORT`; on Podman the bridge cannot reach the host (section 6) |
| p2psandbox: "a codex-elevated job reached a loopback port" | P2P-AI's WFP block is missing (helper older than 2026-11-30, or `--setup` prompt declined): run `p2p-winbox-codex --setup` again and accept both prompts |
| p2psandbox: "this account needs full control of the runner's work folder" | Usual on a second drive: see the same row in [sandbox-runner.md](sandbox-runner.md), section 7 |
| p2psandbox: "the work folder lets Everyone write" | Move the runner's work root to a folder with user-only permissions, for example under `%LOCALAPPDATA%` |

## 8. Test evidence

- Cloud, 2026-11-30: `cargo test` 13/13 contract tests (HistoryTest run listed in the PR).
- PC, 2026-11-30: release build, `cargo test` 13/13, and the probes that need no elevated setup, 11/11 pass
  ([HistoryTest/runs/2026-11-30_075506Z_winbox-codex_5fe7f96](../../HistoryTest/runs/2026-11-30_075506Z_winbox-codex_5fe7f96/RUN.md)).
- PC, 2026-11-30: rebuild with thin LTO and strip (exes 9-19 MB), the same 13/13 and 11/11, and p2psandbox in
  codex mode refusing to start before setup
  ([HistoryTest/runs/2026-11-30_081947Z_winbox-codex_a903e98](../../HistoryTest/runs/2026-11-30_081947Z_winbox-codex_a903e98/RUN.md)).
- PC, 2026-11-30, after `--setup`: elevated escape probes 19/19 (other account, profile unreadable, `deny_read`,
  writes limited, loopback and outbound blocked, wall time) and p2psandbox's codex start-up proof (passes on a
  user-only work folder, refuses an Everyone-writable one)
  ([HistoryTest/runs/2026-11-30_082425Z_winbox-codex_84f1947](../../HistoryTest/runs/2026-11-30_082425Z_winbox-codex_84f1947/RUN.md)).
  **Correction:** the loopback and outbound checks of that run are invalid (Winsock did not load without
  `SystemRoot`); see the run's NOTES.md.
- PC, 2026-11-30: live e2e with the helper that sets the system variables: the runner refused to start because a
  job reached a loopback listener; direct check: outbound blocked ("Bad access"), loopback reached; with the old
  helper Winsock failed to load
  ([HistoryTest/runs/2026-11-30_103605Z_winbox-codex_5c0a7ee](../../HistoryTest/runs/2026-11-30_103605Z_winbox-codex_5c0a7ee/RUN.md)).
- PC, 2026-11-30, after `--setup` with P2P-AI's WFP block: a job can reach neither a 127.0.0.1 listener nor the
  internet ("Bad access" both); native end-to-end 9/9 (runner start-up proof, node over `sandbox_addr`, Windows copy
  on `codex-elevated`, `windows.exec.run_command`, runs as the sandbox account, `[vm]`-only flow refused); Windows
  unit tests 4/4
  ([HistoryTest/runs/2026-11-30_111852Z_winbox-codex_de98a60](../../HistoryTest/runs/2026-11-30_111852Z_winbox-codex_de98a60/RUN.md)).
- PC, 2026-11-30, Docker Desktop: the `compose.windows-host.yml` bridge path 6/6 (runner on loopback only, bridge to
  `host.docker.internal`, a no-network client in the node's group reads the runner through the socket, another group
  is refused)
  ([HistoryTest/runs/2026-11-30_111853Z_winbox-codex_de98a60](../../HistoryTest/runs/2026-11-30_111853Z_winbox-codex_de98a60/RUN.md)).
- Cloud, 2026-12-22: a job's variables stay with its command. 22 tests on Linux; 27 in the Windows program under Wine;
  the real runner and the real helper together under Wine; 16 deliberate changes in the crate, each noticed by a test
  ([HistoryTest/runs/2026-12-22_184220Z_sandbox-job-env_be37089](../../HistoryTest/runs/2026-12-22_184220Z_sandbox-job-env_be37089/RUN.md)).
  Wine is not Windows and nothing ran after an elevated set-up: the check on a PC followed on 2026-12-26 (next entry).
- PC, 2026-12-26, Windows build 26300, normal user, commit `ad3b94ace`: Go packages 53 passed with the three allowed skips, the
  helper's 27 tests passed and its release build succeeded. Without a finished set-up only `codex-restricted` is offered, the
  elevated kind is refused without a prompt (exit 2), and variables that a request may not set are left out. A job inside a
  finished elevated set-up was not run again. Record:
  [2026-12-26_142133Z_sandbox-windows_ad3b94a](../../HistoryTest/runs/2026-12-26_142133Z_sandbox-windows_ad3b94a/RUN.md).
