# Codex Linux sandbox backend (`codex-linux`, ADR-039 M11)

Built 2026-12-07. Plan: [multi-upstream-dev-orchestrators-plan.md](multi-upstream-dev-orchestrators-plan.md) phase M11,
choice O10 (pinned Codex helpers by default). Windows counterpart: [codex-windows-sandbox.md](codex-windows-sandbox.md).
Commands: [p2p-codexbox-linux](../commands/p2p-codexbox-linux.md), [p2psandbox](../commands/p2psandbox.md).

## 1. Overview

A Linux volunteer or Dev-Orchestrator slot node can run job steps on its own computer inside **OpenAI Codex's Linux
sandbox** (bubblewrap for the file system and namespaces, plus `no_new_privs` and a seccomp filter), as a third Linux
runner backend next to `container` and `linux-native` (ADR-057). The helper `p2p-codexbox-linux` links Codex's
`codex-linux-sandbox` crate at the pinned tag `rust-v0.172.0` (Apache-2.0) and speaks the same command line as
`p2p-nativebox`, so the Go runner needed only a backend switch.

**Installed Codex CLI (opt-in, choice O10 option B, built 2026-12-12).** The owner may point the helper at a Codex CLI
they installed themselves (`P2P_SANDBOX_CODEX_CLI=/abs/path/codex`). The helper still does every check, the bubblewrap
choice, the limits and the restricted profile; only the program that runs Codex's sandbox stage changes (the installed
`codex` started as `codex-linux-sandbox`). It is labelled "your Codex install (not pinned)", checked on every step
(owner, permissions, `codex --version` inside the tested range, no bundled bubblewrap beside it), and when any check
fails the pinned helper runs the stage instead. See §4a.

Not built here: **codex-macos** (needs a Mac to build and test, M8/M11 macOS part).

## 2. How it works

```mermaid
sequenceDiagram
  participant R as p2psandbox (Go runner)
  participant H as p2p-codexbox-linux exec
  participant C as Codex stage (same program)
  participant B as system bwrap
  participant J as job step
  R->>H: exec [--accept-unfixed-bwrap] --workspace WS --read ... -- PROG ARGV
  H->>H: check WS, check bwrap (system, root-owned, >= 0.12.0), build profile, set rlimits
  H->>C: execv self --sandbox-policy-cwd WS --permission-profile {...} -- PROG ARGS
  C->>C: refuse unless the profile is managed + restricted FS + restricted network
  C->>B: bwrap --tmpfs / --ro-bind (platform defaults, read roots, helper) --bind WS --unshare-* --cap-drop ALL
  B->>C: inner stage: no_new_privs + seccomp
  C->>J: exec PROG
```

* Start-up: `p2psandbox` with `P2P_SANDBOX_BACKEND=codex-linux` checks `P2P_SANDBOX_CODEXBOX`, runs
  `p2p-codexbox-linux probe` (9 required checks, through the real `exec` path) and refuses to serve unless all pass.
  The runner's record says `isolation: "host-os"`, `backend: "codex-linux"`.
* Gateway: `codex-linux` is a Linux backend name (`flow.LinuxBackends`) accepted only from runners whose platform
  record says `os.family: linux`, only with `isolation: host-os`. It is in the default `GATEWAY_FLOW_LINUX_BACKENDS`
  (`container,linux-native,codex-linux`), and owners and flow files (`linux.backends`) can narrow it.
* Read access: Codex's platform defaults (`/bin`, `/sbin`, `/usr`, `/etc`, `/lib`, `/lib64`, `/nix/store`,
  `/run/current-system/sw`), the runner's extra read roots outside those (for example toolchain packs), and the helper's
  own file. Write access: the job workspace only (including its `.git`, `.agents`, `.codex`, `.aws`, which Codex
  would otherwise keep read-only). Network: none.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Codex falls back to its bundled bubblewrap 0.11.2 (symlink-following write outside the sandbox during set-up) | The helper refuses to run when any file sits where Codex looks for a bundled copy; it never ships one | CVE-2026-87766, CWE-59 |
| A vulnerable system bubblewrap | Version must be ≥ 0.12.0 unless the operator states the distribution package is patched (`P2P_SANDBOX_CODEX_BWRAP_UNFIXED=accept`, reported as `accepted_unfixed`) | CVE-2026-87766 |
| A planted `bwrap` earlier on PATH | First `bwrap` on PATH must be root-owned, in a root-owned folder, not group/other-writable, outside the workspace and current folder; the runner's PATH is fixed (jobs cannot set it) | CWE-426, CWE-427 |
| Helper used as an unconfined launcher | The Codex stage runs only with a `managed` profile whose file system and network are both `restricted`, never with Codex's proxy or transparent-TCP modes | NIST AC-6 |
| Job writes outside its workspace or reads user files | Deny-by-default profile: tmpfs root, read-only binds, one writable bind; probe checks secret read, sibling write, system write, `/home` | NIST AC-6, CWE-732 |
| Network exfiltration | New network namespace plus Codex's seccomp socket filter; probe checks loopback and outbound | NIST SC-7 |
| Privilege escalation | `no_new_privs`, all capabilities dropped, new user/pid/ipc namespaces; probe checks `NoNewPrivs: 1` and `Seccomp: 2` | CWE-250 |
| Resource exhaustion | `RLIMIT_AS/CPU/NPROC/NOFILE/FSIZE` from the runner, soft = hard; no core dumps | CWE-400, CWE-528 |
| Argument injection | Job argv only after `--`; operator options (`--accept-unfixed-bwrap`) only from runner config | CWE-88 |
| Silent weakening | Start-up probe, fail closed; probe report logged with the bubblewrap path and version | NIST SI-6, CA-7 |

**Accepted risks** (also in `docs/SECURITY-LOG.md`):

* All of `/etc` is readable (Codex's platform defaults; needed because Codex resolves symlinked read roots, so the ELF
  loader path through `/lib64` exists only via the defaults). Files there that are not world-readable stay unreadable;
  `linux-native` is narrower here.
* A job step sees its program path as `argv[0]` (Codex runs the program by path).
* With the opt-in, a distribution bubblewrap older than 0.12.0 is trusted on the operator's word.

## 4. How to use it

1. Install your distribution's `bubblewrap` (0.12.0+ preferred) and make sure unprivileged user namespaces are allowed.
2. Build the helper: `cd P2P-AI-Nodes/codexbox-linux && cargo build --release`, and install
   `target/release/p2p-codexbox-linux` into a root-owned folder (for example `/opt/p2p-ai/bin`, mode 0755). Do not put
   a `bwrap` file beside it.
3. Check it as the runner's user: `p2p-codexbox-linux probe --work /var/lib/p2p/work` (add `--accept-unfixed-bwrap`
   only if your distribution's advisory says its older bubblewrap is fixed).
4. Start the runner with `P2P_SANDBOX_BACKEND=codex-linux`, `P2P_SANDBOX_CODEXBOX=/opt/p2p-ai/bin/p2p-codexbox-linux`
   (and `P2P_SANDBOX_CODEX_BWRAP_UNFIXED=accept` in the case above).
5. On the gateway, `GATEWAY_ACCEPT_HOST_RUNNERS` must allow host-os runners, and `GATEWAY_FLOW_LINUX_BACKENDS` must keep
   `codex-linux` (it does by default).

## 4a. Using an installed Codex CLI (opt-in)

1. Install the Codex CLI (for example `npm install -g @openai/codex@0.177.3`) so the `codex` program file is owned by
   root or by the runner's user and is not writable by group or others. Use the real program file, for example
   `<npm prefix>/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex`,
   not the Node.js wrapper script (`--version` must print `codex-cli X.Y.Z` with no Node.js in between).
2. **Remove Codex's own bubblewrap** beside it: `rm <that folder>/../codex-resources/bwrap`. npm ships it, and the
   helper refuses any bundled bubblewrap (CVE-2026-87766); the system bubblewrap is used instead.
3. Check it: `p2p-codexbox-linux probe --codex-cli /abs/path/codex --work /var/lib/p2p/work`. The report's
   `confinement.stage` says `"source": "installed"` with the version, or `"source": "helper"` and
   `installed_cli_refused` with the reason.
4. Start the runner with `P2P_SANDBOX_CODEX_CLI=/abs/path/codex` next to the settings in §4. The runner logs a warning
   when the CLI was refused at start-up.

Tested range: **codex-cli 0.177.x** (`TESTED_MIN`/`TESTED_MAX` in `src/cli.rs`; end-to-end script `P2P-AI-Nodes/codexbox-linux/scripts/e2e-installed-cli.sh`). Codex changes every week; a newer
release is refused (pinned helper used) until someone re-runs the end-to-end test and widens the range.

## 5. Dependencies

| Name | Version | Purpose | CVE check (2026-12-07, OSV.dev) |
|---|---|---|---|
| `codex-linux-sandbox`, `codex-protocol` | git tag `rust-v0.172.0` (3d86e43b) | The sandbox and its profile type | No advisories for the Codex crates themselves |
| `libc` | 0.2.x (lock) | `setrlimit`, `execv` | none |
| `serde`, `serde_json` | 1.x (lock) | Profile and probe JSON | none |
| System `bubblewrap` | ≥ 0.12.0 (or a patched distribution package) | Sandbox construction | CVE-2026-87766 below 0.12.0 |
| Installed Codex CLI (opt-in only) | `@openai/codex` 0.177.x, owner-installed, not shipped | Alternative sandbox stage | Not scanned by us (the owner's install); its bundled bubblewrap must be removed |

`Cargo.lock` starts from Codex's own lock at the tag; semver-compatible updates were applied for advisories
(tokio, rustix, zstd/zstd-safe, serde_with, cookie, event-listener, block-buffer, url 2.5.9, heapless 0.9.4).
Remaining OSV findings (`HistoryTest/runs/2026-12-07_081415Z_codexbox-linux_a98ce5c`):

* Unmaintained notices only: `atomic-polyfill`, `chrono` (RUSTSEC-2026-0543), `derivative`, `fxhash`, `paste`, `pin-utils`.
* `etherparse 0.21.0` (RUSTSEC-2026-0596, pinned `=0.21.0` by Codex): used only by Codex's transparent-TCP mode, which
  the helper refuses.
* `hickory-proto`/`hickory-resolver 0.25.2` (DNS advisories, via `rama-dns` in `codex-network-proxy`): used only by
  Codex's managed network proxy, which the helper refuses (network is always `restricted`).
* `heapless 0.7.17` (via `starlark` in `codex-execpolicy`): exec-policy parsing, not on the sandbox path.
* `opentelemetry_sdk 0.31.0` (GHSA-w9wp-h8wv-79jx, via `codex-otel`/`codex-windows-sandbox`): no telemetry is set up.

Re-check with: `python3 osv_lock.py P2P-AI-Nodes/codexbox-linux/Cargo.lock` (in the scan run's `projects/input`) or
`cargo audit` in `P2P-AI-Nodes/codexbox-linux`.

## 6. Limitations and known risks

* Linux only; codex-macos waits for a Mac.
* Installed CLI opt-in: the stage program is the owner's own install, which we neither build nor scan; its stage
  interface (`codex-linux-sandbox --sandbox-policy-cwd ... --permission-profile JSON`) is internal to Codex and can
  change in any release, hence the narrow tested range and the fall-back to the pinned helper. Inside the sandbox
  the job can read (not change) that `codex` file, like the helper's own file.
* The release helper is about 10 MB and pulls Codex's large dependency graph (about 580 crates on Linux).
* Ubuntu 24.04's bubblewrap is 0.9.0; Ubuntu listed 24.04 as vulnerable to CVE-2026-87766 when this was written, so
  such hosts should install 0.12.0+ rather than use the opt-in.
* Codex adds masks under the workspace for `.git`-style folders only when they are not writable; the helper makes them
  writable on purpose (the workspace is per job).

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `bubblewrap older than 0.12.0` | Install 0.12.0+, or set the opt-in only for a patched distribution package |
| `a bundled bwrap sits beside this program` | Remove `bwrap` / `codex-resources/bwrap` next to the helper |
| `no bwrap on PATH` | Install the distribution's bubblewrap package |
| `the bwrap on PATH must be a root-owned system program` | Use the distribution's `/usr/bin/bwrap`, not a user copy |
| `the sandboxed probe did not answer` | User namespaces are blocked (for example `kernel.apparmor_restrict_unprivileged_userns=1` without a profile for bwrap) |
| `bwrap: Can't create file at ...` | A `--read` root is a symlink inside another root; drop it (roots under the platform defaults are dropped automatically) |
| Runner exits 2 with `P2P_SANDBOX_CODEXBOX` | Path not absolute, wrong file name, or writable by group/others |
| Runner exits 2 with `P2P_SANDBOX_CODEX_CLI` | Not an absolute, clean path of a file named `codex` |
| `installed_cli_refused: ... outside the tested range` | Install a tested release (0.177.x) or keep the pinned helper |
| `installed_cli_refused: ... bundled bwrap` (stage `helper`) | Remove `codex-resources/bwrap` beside the installed CLI (§4a step 2) |
| `installed_cli_refused: ... owned by root or this user` | The file is writable by group/others or owned by another user; fix ownership/mode |

## 8. Test evidence

* Installed Codex CLI opt-in (2026-12-12, codex-cli 0.177.3): helper unit tests 15/15 + clippy
  [2026-12-12_125014Z_codexbox-linux_0aac111](../../HistoryTest/runs/2026-12-12_125014Z_codexbox-linux_0aac111/RUN.md); non-root e2e 7/7
  (probe 9/9 through the installed stage, confined exec, fall-back for bundled bwrap / untested version /
  group-writable CLI) [2026-12-12_125015Z_codexbox-linux_0aac111](../../HistoryTest/runs/2026-12-12_125015Z_codexbox-linux_0aac111/RUN.md);
  Go node module + real-helper codex-linux tests [2026-12-12_125028Z_node-go_0aac111](../../HistoryTest/runs/2026-12-12_125028Z_node-go_0aac111/RUN.md).
  Note: the probe's `read_home_blocked` check fails when `--work` is under `/home` (the workspace's parent folders are
  visible); use a work folder outside `/home`, as §4 does.
* Helper unit tests + clippy: `HistoryTest/runs/2026-12-07_080852Z_codexbox-linux_47549fc` (12 pass, no warnings).
* End to end as a non-root user (probe 9/9, refusal without opt-in, Go tests with the real helper):
  `HistoryTest/runs/2026-12-07_080857Z_codexbox-linux_47549fc` and, after the lock updates,
  `HistoryTest/runs/2026-12-07_081410Z_codexbox-linux_a98ce5c` (pass).
* Dependency scan: `HistoryTest/runs/2026-12-07_081415Z_codexbox-linux_a98ce5c` (partial: findings above).
* Whole gateway and Go node: `HistoryTest/runs/2026-12-07_081422Z_gateway_a98ce5c`,
  `HistoryTest/runs/2026-12-07_081658Z_node-go_a98ce5c` (pass).
* Not yet: a run on a host with bubblewrap 0.12.0+ (without the opt-in), and the full PC pass.
