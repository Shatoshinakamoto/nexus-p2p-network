# `p2p-winbox-codex` — run one command in OpenAI Codex's Windows sandbox

Source: `P2P-AI-Nodes/winbox-codex/`. Feature, threat model and dependencies:
[features/codex-windows-sandbox.md](../features/codex-windows-sandbox.md). Decision: ADR-036 in
[DECISIONS.md](../DECISIONS.md).

## Purpose and privileges

A small helper that P2P-AI's Windows runners call to run one command inside the Codex Windows sandbox, so they do
not have to link Codex's Rust code. Run it as the **normal user**. Only `--setup` and `--uninstall` ask for an
administrator prompt (UAC), because they create or remove local accounts and firewall rules; a job never does.

## Synopsis

```text
p2p-winbox-codex                      < request.json   (one request on stdin, one result on stdout)
p2p-winbox-codex --check
p2p-winbox-codex --setup
p2p-winbox-codex --uninstall --yes
p2p-winbox-codex --install-netblock   (internal: started elevated by --setup)
p2p-winbox-codex --version
```

## Options

| Option | Argument | What it does | Security notes |
|---|---|---|---|
| (none) | JSON on stdin, at most 1 MiB | Checks the request, runs the command, writes the result | Every field is validated before the sandbox is touched; refusals never echo values |
| `--check` | none | Prints `{version, codex, os, backends, setup_complete}`; `backends` lists `codex-elevated` only when setup is complete, and always `codex-restricted` on Windows. Since 2026-12-22 by the same test as every request: the setup's records, the settings stored with them and both accounts (they exist, are not disabled, no expired password) | Read-only |
| `--setup` | none | Runs `whoami.exe` once in elevated mode in `%LOCALAPPDATA%\P2P-AI\winbox-codex\setup-probe`, which makes the Codex library run its one-time setup (UAC prompt): local accounts `CodexSandboxOffline`/`CodexSandboxOnline`, DPAPI-protected passwords, Windows Firewall and WFP rules, ACLs. Then starts `--install-netblock` elevated (a second UAC prompt, also on a re-run) for P2P-AI's own loopback block; reports `ok` only when both are done | Machine-wide change; shared with an installed OpenAI Codex CLI. Re-run it after updating from a helper older than 2026-11-30 |
| `--uninstall --yes` | none | Removes P2P-AI's WFP block, then the sandbox accounts, firewall/WFP rules and the installation record (Codex's `clean_up_legacy_windows_sandbox`); needs an administrator prompt | **Dangerous**: also turns off an installed Codex CLI's own elevated sandbox until Codex sets it up again; hence the required `--yes` |
| `--install-netblock` | none | Internal, started elevated by `--setup`: adds persistent WFP filters (P2P-AI's own provider and sublayer) that block every connect and accept of the `CodexSandboxOffline` account, loopback included, because Codex's firewall loopback rules do not stop loopback connects (src/netblock.rs). Exit 0 on success, 1 otherwise (reason on stderr) | Refuses unless elevated; takes no input; idempotent |
| `--version` | none | Prints the helper version and the Codex tag | none |

Any other argument prints the usage and exits 2.

## Request (contract version 1)

Unknown fields are refused.

| Field | Type | Required | Allowed values | Meaning |
|---|---|---|---|---|
| `version` | integer | yes | `1` | Contract version |
| `backend` | string | yes | `codex-elevated`, `codex-restricted` | Which Codex level runs the command |
| `origin` | string | yes | `user`, `model` | `model` for anything a model, agent run, MCP exec or gateway job asked for. `codex-restricted` + `model` is refused (`backend_refused`) |
| `program` | string | yes | absolute `X:\...\name.exe` | The program; `.bat`/`.cmd` refused |
| `args` | list of strings | no | at most 256, each ≤ 32 KiB, no NUL | Arguments, passed as an argument list (no shell) |
| `cwd` | string | yes | absolute path inside one of `writable_roots` | Working folder |
| `env` | object | no | at most 128; names `[A-Za-z0-9_()]`, not `CODEX_HOME`, `COMSPEC`, `PATHEXT`, `SystemRoot`, `windir`, `__COMPAT_LAYER`, `_NT_SYMBOL_PATH`, `_NT_ALT_SYMBOL_PATH`; values ≤ 32 KiB, no NUL. Names of the families `CODEX_...`, `SBX_...` and `..._PROXY` (any case) are left out, see below | The command's environment. The library also adds `PATH` handling, a non-interactive pager and git's `safe.directory` for `cwd` |
| `writable_roots` | list of paths | yes | 1-16 absolute paths, no drive roots | Folders the command may write (`.git` and `.codex` inside stay read-only). A `TEMP` or `TMP` in `env` adds none (since 2026-12-22), so let both name a folder inside one of these |
| `read_roots` | list of paths | no | 0-16 absolute paths | Elevated only: extra folders it may read (toolchains). Windows' folders, the writable roots and the program's folder are added |
| `deny_read` | list of paths | no | 0-16 absolute paths | Paths it must not read |
| `network` | boolean | no | `false` | `true` is refused (`network_refused`) |
| `wall_s` | integer | yes | 1-86400 | Wall-clock limit |
| `max_output_bytes` | integer | no | 1-67108864 | Per-stream cap of the returned output (default 1 MiB) |

**Names that are left out (since 2026-12-22).** The request describes a command and never configures the sandbox. The
library could take names of three families for settings of its own: `CODEX_...`, `SBX_...` and `..._PROXY`, in any case.
The command runs without them, and stderr says how many there were, not which. A command has no network, so it has no use for
a proxy. After that the library is asked what it would read from the rest; if that is anything but the fixed offline
settings, the answer is `sandbox_failed` and nothing is started, so a name that a later version adds cannot take effect.
The runner applies the same rule before it sends a request. Both are tested with `testdata/env-names.json`
(`left_out`, `passed_on`: general examples, not a list of the names in use).

Paths: drive-absolute only (`C:\...`, `/` is read as `\`); refused: relative paths, `C:foo`, UNC and `\\?\`/`\\.\`
forms, `.` and `..`, `:` after the drive (alternate data streams), trailing dots or spaces, `<>"|?*` and control
characters.

## Result

One JSON object and a newline on stdout:

```json
{"version":1,"ok":true,"backend":"codex-elevated","exit_code":0,"timed_out":false,
 "stdout_b64":"...","stderr_b64":"...","stdout_truncated":false,"stderr_truncated":false}
```

When the command's output made the helper pass its memory bound (4 x `max_output_bytes` + 128 MiB of growth, checked
every 50 ms, `src/memguard.rs`, since 2026-12-07), the command's job is ended and the result is
`"ok":true,"exit_code":125,"timed_out":false,"output_limited":true` with both streams marked truncated (the field is
absent on every other result). `p2psandbox` then prints one line and returns 125.

or `{"version":1,"ok":false,"error":"<code>","message":"<fixed text>"}`. Codes: `request_too_large`, `bad_request`,
`bad_version`, `bad_path`, `bad_program`, `bad_env`, `network_refused`, `backend_refused`, `setup_required`,
`sandbox_failed`, `unsupported_os`. The library's own error text (which can name local paths) goes to **stderr**
only.

## Environment variables read

Names of the families `CODEX_...`, `SBX_...`, `..._PROXY` and `OPENAI_...` are removed from the program's own environment
when it starts, in every mode, so its behaviour depends on its options and the request only (since 2026-12-22).

| Variable | Use |
|---|---|
| `LOCALAPPDATA` | Base of the helper's home `%LOCALAPPDATA%\P2P-AI\winbox-codex` (must be a plain absolute path) |
| `SystemRoot` | Finds `whoami.exe` for `--setup` (default `C:\Windows`) |
| `SystemRoot`, `ProgramData`, `ProgramFiles`, `ProgramFiles(x86)`, `ProgramW6432`, `CommonProgramFiles`, `CommonProgramFiles(x86)`, `CommonProgramW6432`, `PROCESSOR_ARCHITECTURE`, `NUMBER_OF_PROCESSORS` | Copied into every command's environment (added 2026-11-30) so Windows programs such as PowerShell start: paths only when they pass the same path checks as the request, `PROCESSOR_ARCHITECTURE` only `AMD64`, `ARM64` or `x86`, `NUMBER_OF_PROCESSORS` 1-4 digits. `windir` and `SystemRoot` come from the checked `SystemRoot`, `ComSpec` is `<SystemRoot>\System32\cmd.exe`, `PATHEXT` is fixed and `OS` is `Windows_NT`. A request `env` entry with the same name (any case) is replaced |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The command ran (its own exit code is in the result), or `--check`/`--setup`/`--uninstall`/`--version` succeeded |
| 1 | The sandbox failed (`sandbox_failed`), or setup/uninstall failed |
| 2 | The request was refused, `setup_required` (never set up, or the setup was changed since), or a bad option |
| 3 | Not on Windows (`unsupported_os`) |

## Files it needs beside it

`codex-command-runner.exe` and `codex-windows-sandbox-setup.exe`, built from the same source folder
(`cargo build --locked --release --bins`). The Codex library looks for them in the same folder as the helper.

## Examples

Basic: what works here?

```bat
p2p-winbox-codex.exe --check
```

Common: run `go test` for a person's own project (codex-elevated, offline):

```bat
p2p-winbox-codex.exe < req.json
```

with `req.json`:

```json
{"version":1,"backend":"codex-elevated","origin":"model",
 "program":"C:\\Program Files\\Go\\bin\\go.exe","args":["test","./..."],
 "cwd":"C:\\p2p\\work\\proj","writable_roots":["C:\\p2p\\work\\proj"],
 "read_roots":["C:\\Program Files\\Go"],"deny_read":[],"wall_s":600}
```

Advanced: the Windows sandbox runner uses it for every step with
`P2P_SANDBOX_BACKEND=codex-elevated` and `P2P_SANDBOX_CODEX_HELPER=C:\p2p\winbox\p2p-winbox-codex.exe`
([commands/p2psandbox.md](p2psandbox.md)).

## Updating the Codex tag

1. Change `tag = "rust-v0.172.0"` for every Codex crate in `Cargo.toml`.
2. Copy `vendor/codex/` again from the new tag (see `vendor/codex/README.md`), unchanged apart from the header.
3. Start `Cargo.lock` from Codex's own lockfile at that tag (`git show <tag>:codex-rs/Cargo.lock`), let Cargo prune
   it, then raise only patch/minor versions that fix advisories.
4. Look for new names that the library or its two programs read from the environment (`env::var`, `env_map` and
   `from_environment` in `codex-windows-sandbox`). A name outside the families above needs a change in `is_library_setting`
   (`src/contract.rs`) **and** `sandboxSetting` (`P2P-AI-Nodes/Go/internal/sandbox/jobenv.go`), with a general example in
   `testdata/env-names.json`. Also compare what decides that a setup is needed with `elevated_ready` (`src/run_windows.rs`).
5. Re-run the OSV scan, `cargo test`, the PC build and the escape probes; record them in HistoryTest and
   [SECURITY-LOG.md](../SECURITY-LOG.md).

## Verification

```bat
cd P2P-AI-Nodes\winbox-codex
cargo test --locked
cargo build --locked --release --bins
osv-scanner --lockfile Cargo.lock
```

On Windows `cargo test` also runs the tests of `src/run_windows.rs`. They read, but set nothing up, and never show a UAC
prompt.
