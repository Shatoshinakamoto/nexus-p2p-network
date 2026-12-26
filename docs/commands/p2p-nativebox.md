# `p2p-nativebox` — the built-in native sandbox helper

## Purpose and privileges

`p2p-nativebox` confines one job step without a container or VM (ADR-057,
[features/native-sandbox.md](../features/native-sandbox.md)). The Go sandbox runner `p2psandbox` starts it for every
step when `P2P_SANDBOX_BACKEND` is `linux-native` or `windows-mxc`. It runs as the **ordinary desktop user**: it
needs no root, no administrator, no setuid bit and no service. People do not normally run it by hand, except
`probe`/`check` to see whether a computer can use the built-in sandbox.

Source: `P2P-AI-Nodes/nativebox/` (own Cargo workspace and `Cargo.lock`).

## Synopsis

```text
p2p-nativebox exec --workspace DIR [--read PATH]... [--mem-mb N] [--cpu-s N] [--nproc N] [--nofile N] [--fsize-mb N] -- PROGRAM ARGV0 [ARGS...]   (Linux)
p2p-nativebox probe --work DIR [--read PATH]...                                                                  (Linux)
p2p-nativebox run      < request.json > result.json                                                              (Windows)
p2p-nativebox check                                                                                              (Windows)
p2p-nativebox version
```

## Subcommands and flags

### `exec` (Linux)

Confines itself, then `execve`s PROGRAM in place (same PID, stdio and process group). Never returns on success.

| Flag | Argument | Default | Allowed | What it does | Security notes |
|---|---|---|---|---|---|
| `--workspace` | absolute path | required | no `.`/`..`, ≤ 4096 bytes | The only folder the step may write; also readable/executable | Must be the job's own workspace |
| `--read` | absolute path | none (repeatable) | ≤ 32 roots | Folders/files the step may read and execute | Never name `$HOME` or `/`; each root widens what job code can read |
| `--mem-mb` | integer | 0 (inherit) | 0–1048576 | RLIMIT_AS per process, MiB | Bounds memory per process (not per tree) |
| `--cpu-s` | integer | 0 | 0–86400 | RLIMIT_CPU seconds | |
| `--nproc` | integer | 0 | 0–65536 | RLIMIT_NPROC (counts all the user's processes) | The runner adds the user's running count |
| `--nofile` | integer | 0 | 0–65536 | RLIMIT_NOFILE | |
| `--fsize-mb` | integer | 0 | 0–1048576 | RLIMIT_FSIZE, MiB | |
| `--` | | required | | Ends the options; then PROGRAM (absolute) and the full argv including argv0 | |

Unknown, repeated or out-of-range options are refused before anything is applied (fail closed).

### `probe` (Linux)

`--work DIR` (a folder the probe may use) and `--read PATH`... as above. Runs a child through the same confinement
and checks that it can write its workspace and cannot write or read outside, open a socket, ptrace, or create
namespaces. Prints one JSON object (`ok`, `backend`, `version`, `confinement` {`landlock` full|partial, `landlock_abi`,
`netns`, `private_tmp`, `seccomp`}, `checks`, `error`).

### `run` (Windows)

Reads one JSON request (contract version 1, the same as `p2p-winbox-codex`; at most 1 MiB) on stdin and writes one
JSON result on stdout. Request fields: `version`, `backend` (only `windows-mxc`), `origin`, `program` (absolute
`.exe`), `args`, `cwd` (inside a writable root), `env`, `writable_roots`, `read_roots`, `deny_read`, `network` (must be false), `wall_s`, `max_output_bytes`.
The step runs in an MXC ProcessContainer with deny-all network, file allow-lists from the roots and UI deny.
Result: `version`, `ok`, `backend`, `exit_code`, `timed_out` (exit 124), `stdout_b64`/`stderr_b64` (byte-capped),
`stdout_truncated`/`stderr_truncated`, and on failure an `error` with a fixed `code` and `message`.

### `check` (Windows)

Probes whether MXC can serve here and prints `{"version":1,"setup_complete":bool,"backends":["windows-mxc"],
"tier":"base-container","error":null}`.

## Environment variables

None are read for policy. On Linux `exec` hands the environment it was started with to PROGRAM; the runner builds it and
leaves out names that start with `GLIBC_`, because they would tune this program before it is confined
([Job environment](../features/sandbox-runner.md#job-environment)). On Windows the job's environment is built from scratch: system variables, then the
request's (a request may not override a system variable), then `LOCALAPPDATA`, `TEMP`, `TMP` pointing into the
first writable root when missing. Build-time: `MXC_TELEMETRY_COMPONENT_PATH=""` (set in `.cargo/config.toml`) keeps
Microsoft's telemetry component out of release builds.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | `probe`/`check` ok; `run`: the command ran (its own code is in the JSON) |
| 1 | `probe`/`check`: a required check failed; `run`: the request was refused or the sandbox failed |
| 2 | Bad command line |
| 126 | `exec`: the sandbox could not be set up; PROGRAM did not run |
| 127 | `exec`: PROGRAM could not be started |

Messages on stderr are fixed text and never echo input (CWE-117, CWE-209).

## Security

- Fail closed: any error before `execve` exits 126; `run` refuses rather than starting an unconfined process.
- The runner only accepts the helper at an absolute path named `p2p-nativebox[.exe]` that is not group/other-writable.
- `exec` closes inherited descriptors; there is no flag that turns the network on.

## Examples

```sh
# Basic: can this Linux computer use the built-in sandbox?
p2p-nativebox probe --work "$(mktemp -d)"

# Common: what the runner runs for a step
p2p-nativebox exec --workspace /home/me/.p2p-ai/builtin/runner-work/j1 --read /usr --read /lib --read /lib64 \
  --mem-mb 4096 --nproc 64 -- /usr/bin/python3 python3 -c 'print(1)'
```

```bat
rem Windows: check, then one request
p2p-nativebox.exe check
p2p-nativebox.exe run < request.json
```

## Verification

Build checks: `cargo test --locked` (21 tests); on Windows the build log shows
`MXC_BUILD_REQUIRED_COLLECTION_ELIGIBLE=0`. Scan: `osv-scanner --lockfile P2P-AI-Nodes/nativebox/Cargo.lock`,
`cargo audit`. Evidence: [features/native-sandbox.md](../features/native-sandbox.md) section 8.
