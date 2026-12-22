# `p2p-codexbox-linux` — Codex Linux sandbox helper (ADR-039 M11)

Feature page: [features/codex-linux-sandbox.md](../features/codex-linux-sandbox.md). Source: `P2P-AI-Nodes/codexbox-linux`.

## Purpose and privileges

The Go sandbox runner (`p2psandbox`, `P2P_SANDBOX_BACKEND=codex-linux`) starts every job step through this program. It
checks the system bubblewrap, applies the step's resource limits, and hands the step to OpenAI Codex's Linux sandbox
(crate `codex-linux-sandbox`, tag `rust-v0.172.0`), which builds a bubblewrap sandbox, sets `no_new_privs` and a
seccomp filter, and runs the step inside.

It runs as the runner's own **non-root** user. It needs no capabilities and no setuid bit; bubblewrap creates
unprivileged user namespaces (the kernel must allow them).

## Synopsis

```
p2p-codexbox-linux exec [--accept-unfixed-bwrap] [--codex-cli PATH] --workspace DIR [--read PATH]... [--mem-mb N]
                        [--cpu-s N] [--nproc N] [--nofile N] [--fsize-mb N] -- PROGRAM ARGV0 [ARGS...]
p2p-codexbox-linux probe [--accept-unfixed-bwrap] [--codex-cli PATH] --work DIR [--read PATH]...
p2p-codexbox-linux version
```

The command line is the same as [`p2p-nativebox`](p2p-nativebox.md) on Linux, so the runner drives both the same way.

## Subcommands and flags

### `exec`

| Flag | Argument | Default | Allowed | What it does |
|---|---|---|---|---|
| `--accept-unfixed-bwrap` | none | off | leading owner option, once | Accept a system bubblewrap older than 0.12.0 (see Security). Set by the runner from `P2P_SANDBOX_CODEX_BWRAP_UNFIXED=accept`, never by a job |
| `--codex-cli` | path | off | leading owner option, once; absolute, clean, file named `codex` | Run Codex's sandbox stage from this installed Codex CLI instead of the helper itself (choice O10 B). Checked every call: owned by root or this user, not group/other-writable, not in the workspace, `codex --version` = `codex-cli 0.177.x`, no bundled bubblewrap beside it. If any check fails the helper's own pinned stage is used. Set by the runner from `P2P_SANDBOX_CODEX_CLI`, never by a job |
| `--workspace` | path | required | absolute, no `.`/`..`/empty segments, not `/`, a folder of this user (not a link) | The only writable place (including its `.git`, `.agents`, `.codex`, `.aws`) |
| `--read` | path | none | same path rules, at most 32 | Extra read-only roots. Roots inside Codex's platform defaults (below) are dropped as redundant |
| `--mem-mb` | number | inherited | 0..1048576 | `RLIMIT_AS` per process |
| `--cpu-s` | number | inherited | 0..86400 | `RLIMIT_CPU` |
| `--nproc` | number | inherited | 0..65536 | `RLIMIT_NPROC`, added to the user's running processes (+4 for Codex's stages) |
| `--nofile` | number | inherited | 0..65536 | `RLIMIT_NOFILE` |
| `--fsize-mb` | number | inherited | 0..1048576 | `RLIMIT_FSIZE` |
| `--` | | required | | Then the absolute program path and its argv. The step's own argv[0] is replaced by the program path (Codex runs the program by path) |

Always readable (Codex `minimal` platform defaults): `/bin`, `/sbin`, `/usr`, `/etc`, `/lib`, `/lib64`, `/nix/store`,
`/run/current-system/sw` (when present), plus this program's own file. Network: none.

### `probe`

Runs a scratch job through the real `exec` path and prints one JSON report:
`{"ok", "backend": "codex-linux", "version", "confinement": {"bwrap": {path, version, fixed, accepted_unfixed, setuid}, "codex", "stage": {"source": "helper"|"installed", "codex", "path"?, "label"?, "installed_cli_refused"?}, "network"}, "checks": [{name, ok, required}], "error"}`.
With `--codex-cli`, the checks run through the installed CLI's stage when it is accepted.

Checks (all required): `write_workspace`, `read_secret_blocked`, `write_outside_blocked`, `write_system_blocked`,
`read_home_blocked`, `loopback_blocked`, `outbound_blocked`, `no_new_privs`, `seccomp_filter`.

`--work` must be a folder the runner owns; `--read` as for `exec` (default: the runner's default read roots).

### `version`

Prints `p2p-codexbox-linux 0.1.0 (codex rust-v0.172.0)`.

## Environment variables

| Name | Read by | Use |
|---|---|---|
| `PATH` | `exec`, `probe` | Finds `bwrap` (first match, as Codex does). The runner sets a fixed PATH; jobs cannot change it |

`exec` hands the environment it was started with to the program. The runner builds it and leaves out names that start with
`GLIBC_`, because they would tune this program and `bwrap` before anything is confined
([Job environment](../features/sandbox-runner.md#job-environment), since 2026-12-22).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | `probe`: every required check passed; `exec`: the step's own code |
| 1 | `probe`: a check failed or the sandbox could not start |
| 2 | Bad command line |
| 126 | The sandbox could not be set up; the program did not run (bubblewrap refused, workspace not valid, limit not set, Codex stage refused) |
| other | The step's own exit code |

## Security

* **Bubblewrap (CVE-2026-87766, CWE-59):** Codex falls back to a bundled bubblewrap 0.11.2 when no system copy exists.
  This program refuses to run when a `bwrap` sits where Codex looks for the bundled one (`codex-resources/bwrap` beside
  the program or one folder up, or `bwrap` beside it), and requires the first `bwrap` on PATH to be a root-owned file in
  a root-owned folder, not writable by group or others, outside the workspace and current folder, version **0.12.0 or
  later**. `--accept-unfixed-bwrap` relaxes only the version rule. **Dangerous flag:** use it only when your
  distribution's advisory says its older-numbered package carries the fix.
* **Codex stage:** the program only hands over to Codex with a `managed` profile whose file system and network are both
  `restricted`, and never with Codex's network proxy modes, so it cannot be used to start an unconfined command.
* The job's argv only follows `--` (CWE-88). Messages are fixed text (CWE-117, CWE-209). Core dumps off (CWE-528).

## Examples

```sh
# Probe (Ubuntu 24.04 ships bubblewrap 0.9.0: needs the opt-in if Ubuntu's package is patched)
p2p-codexbox-linux probe --work /var/lib/p2p/work

# What the runner does for one step
p2p-codexbox-linux exec --workspace /var/lib/p2p/work/job-1 --read /opt/packs --mem-mb 4096 --nproc 256 \
  -- /usr/bin/python3 python3 -c 'print(1)'

# Runner configuration
P2P_SANDBOX_BACKEND=codex-linux P2P_SANDBOX_CODEXBOX=/opt/p2p-ai/bin/p2p-codexbox-linux p2psandbox
```

## Verification

`HistoryTest` runs `codexbox-linux` (see the feature page, section 8).
