# Local checks without GitHub Actions (`local-ci`)

## Overview

GitHub Actions cannot start jobs on this account. Every job ends with "The job was not started because
recent account payments have failed or your spending limit needs to be increased" (seen on P2P-AI-IDE,
2026-11-17; TandemForge since 2026-11-06). Pull requests in P2P-AI, TandemForge and P2P-AI-IDE therefore
had no automatic checks, and every test was started by hand.

`scripts/local_ci.py` brings the checks back without Actions. It runs on a machine the owner controls
(the Windows PC, where `gh` is already signed in), runs the same checks the old workflows ran, and posts
the results to GitHub as **commit statuses**. Commit statuses are a plain REST API, not part of Actions,
so they use no Actions minutes and are not affected by the billing lock. They show on the pull request
next to (in place of) the old checks: `local-ci` is the summary and `local-ci/<check>` is one per check.

Why not a self-hosted Actions runner? GitHub's docs say self-hosted runner use is free and does not
draw on included minutes (docs.github.com, "Billing and usage", read 2026-11-17). They do not say whether
jobs still start while the account is locked for a failed payment, and the error above names the payment.
A self-hosted runner may hit the same wall, and on a Windows PC it could not run the `ubuntu-latest` jobs
unchanged. The local checker does not depend on Actions at all. A self-hosted runner can still be tried
later; it is the better fit once billing is fixed.

## How it works

```mermaid
flowchart LR
  T[Task Scheduler every 15 min, pythonw, no window] --> P[local_ci.py once]
  P -->|gh api GET pulls, branches| GH[(GitHub REST)]
  P -->|git fetch refs/pull/N/head, main| M[bare mirror per repo]
  M --> W[one worktree per repo, reset + git clean per commit]
  W --> C[checks from local-ci.json, below-normal priority, no window, timeout]
  C --> L[logs in workdir/runs, local only]
  C -->|gh api POST statuses: state + short description| GH
```

1. **Discover.** For each repository in `scripts/local-ci.json`: the head of `main` and the head of each
   open pull request. Pull requests from forks and from authors outside `allowed_authors` are skipped.
2. **Skip what is done.** `state.json` records each `repo@sha` already checked, so a pass only does new
   commits (newest updated first, at most `max_commits_per_pass`).
3. **Check out.** `git fetch` into a bare mirror, then reset the repository's one reusable worktree to the
   commit and run `git clean -ffdx`, so nothing from the previous commit is left behind. The fetched SHA
   must equal the SHA GitHub reported, so the status lands on exactly the commit tested.
4. **Run.** Each check's steps run in order: a program with arguments, a placeholder file, or a Python
   venv kept in `workdir/cache` between commits. Checks marked `shared_cargo_target` (the IDE's Rust
   checks) build into `workdir/cache/<repo>/cargo-target`, which keeps repeat builds fast; P2P-AI's
   `test-all` keeps `./target` because its conformance step runs the binary from there.
5. **Report.** `pending` is posted when a commit starts; then `success`, `failure` (a step exited non-zero)
   or `error` (timeout, a missing tool, checkout failure) for each check, and the summary.

Checks per repository (from the old workflows):

| Repository | Checks |
|---|---|
| P2P-AI | `test-all` (Windows: `scripts/test-all.ps1`; Linux/macOS: `test-all-linux`), `desktop` (view + Tauri shell), `volunteer-setup-ps1` (Windows), `scripts` |
| P2P-AI-IDE | `core`, `shell`, `webview`, `vscode-extension` (added 2026-11-22: `npm ci --ignore-scripts`, `npm run check`, `npm test`; skipped on commits without `vscode-extension/package.json`; the integration test opens a VS Code window, so it stays a cloud run), `supply-chain` (also runs the npm audit gate on `vscode-extension`) |
| TandemForge | `rust`, `frontend`, `python` |

Not carried over: jobs that need Linux-only system packages on a Windows host (WebKitGTK clippy, the
Linux C++ CMake build with apt packages), macOS jobs, release jobs, and the TandemForge commitlint job.
`test-all.ps1` already builds the C++ node and runtime with MinGW on the PC. Security scans
(`security-scans`, Trivy) stay on the manual list in [release-process.md](release-process.md).

## How it is secure

Threat model (STRIDE, short):

| Threat | Control |
|---|---|
| A pull request changes what the runner executes (tampering, elevation) | The config is read from the runner's **own** checkout, never from the commit under test. Only same-repo PRs by `allowed_authors` run (deny by default, NIST AC-3, OWASP A01). |
| Test code steals the owner's GitHub token (information disclosure) | Children get an environment built from an allow-list: `GH_TOKEN`, `GITHUB_TOKEN` and other secrets are not inherited (CWE-526); a check's `env` block may not set secret-like names. See the accepted risk below. |
| Command or argument injection | No shell anywhere (`shell=False`, CWE-78). Programs must be bare tool names resolved on the scrubbed `PATH`, never a path inside the worktree (CWE-427). argv items are single-line and length-capped (CWE-88). |
| Path traversal | Every worktree-relative path is checked before and after resolving (CWE-22, CWE-59). |
| Runaway or hung tests (denial of service on the owner's PC) | Per-check timeout kills the whole process tree (CWE-400). Below-normal priority and no console window on Windows, so games and foreground work keep the CPU and the desktop. |
| Leaking log output to GitHub | Statuses carry only check name, step number, exit code and duration (CWE-532, CWE-200). Logs stay in `workdir/runs`. |
| Log forgery | Audit lines are sanitized of control characters (CWE-117) and UTC-stamped (NIST AU-3, AU-8). |
| Two passes at once | Exclusive lock file with stale-lock recovery (CWE-362). |
| Fetched repo runs hooks | git runs with `core.hooksPath` set to the null device and only https/file transports (CWE-319). |
| Supply chain of the checker itself | Python standard library only. Extra Python packages in configs must be exact pins. |

**Accepted risk.** Checks run as the owner's Windows user, so a malicious test could still call `gh`
itself (the token lives in the user's credential store) or read the user's files. This is acceptable
only because the repositories are private and only the owner's own sessions push to them. Do not add
other authors to `allowed_authors` or point the checker at a public repository without running checks in
a container or a separate low-privilege account first (`TODO(security)` in the security log).

These controls follow NIST SSDF PW.4/PW.7, NIST SP 800-53 AC-3, AC-6, AU-3, SI-10; they do not by
themselves make the setup compliant with any standard.

## How to use it

Requirements on the machine: Python 3.10+, git, `gh` signed in (`gh auth status`), and the toolchains
the checks call (cargo, npm/node, go, Python, PowerShell; MinGW/CMake/Ninja for `test-all`).

1. Put a clean clone of P2P-AI `main` where the checker will live, separate from your own working copy,
   for example `D:\p2p-ai-ci\local-ci\runner`. Update it only on purpose (`git pull`), never from a PR.
2. Check the config: `python scripts\local_ci.py check-config` (lists the checks this OS runs and any
   tool missing from `PATH`).
3. Try one pass without posting: `python scripts\local_ci.py once --dry-run --max 1`.
4. Post for real once: `python scripts\local_ci.py once`.
5. To run every 15 minutes, print the Task Scheduler command and run it yourself:
   `python scripts\local_ci.py print-task --every-min 15`. The task runs `pythonw.exe` (no window) as you,
   without elevation, only while you are logged on. Remove it with the printed `schtasks /Delete` line.

See every option in [commands/local-ci.md](../commands/local-ci.md) and every key in
[configuration/local-ci.md](../configuration/local-ci.md).

To run a check on another of your machines, see [fleet-ci-runners.md](fleet-ci-runners.md) (`p2pnode --ci-op`, SHP-N14). It is a
separate tool: it reads its own checks file and posts no commit statuses.

## Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Python standard library | 3.10+ (tested on 3.13.18) | the checker | no third-party packages |
| git, gh | owner's installed versions | fetch, REST calls | not pinned; keep updated (`winget upgrade`) |
| pytest (installed into check venvs) | 9.2.0 | P2P-AI `test-all`, TandemForge `python` | latest on PyPI 2026-11-17; no advisory in OSV at that date |
| ruff (check venv) | 0.17.5 | TandemForge `python` lint | latest on PyPI 2026-11-17 |

## Limitations and known risks

- Results arrive only while the PC is on and you are logged on; nothing runs when it is off.
- Branch protection "required checks" can name `local-ci` as a required status if you want merges gated.
- Windows-only checks differ from the old `ubuntu-latest` jobs (see "Not carried over").
- The checker trusts the private repositories' authors (accepted risk above).

## Troubleshooting

| Symptom | Fix |
|---|---|
| `another local-ci pass is running` | A pass is still going; or a crash left `workdir\lock`, which clears after `stale_lock_hours`. |
| `error ... not installed` on a check | Install the tool or add it to PATH; `check-config` lists missing tools. |
| `checkout failed on the runner` | `gh auth status`; check `workdir\local-ci.log` for the git message. |
| Nothing posts | `post_statuses` is false, `--dry-run` was used, or the commit is already in `state.json` (use `--force`). |

## Test evidence

- Unit and end-to-end tests (fake `gh`, local origin): [run](../../HistoryTest/runs/2026-11-17_084148Z_local-ci_2a606ae/RUN.md).
- Same tests after keeping trust-store/proxy variables and making dry runs record no state: [run](../../HistoryTest/runs/2026-11-17_084518Z_local-ci_c32d57f/RUN.md).
- Dry run on the real P2P-AI-IDE repository (main and PR #4, cloud, no statuses posted): core, webview, supply-chain pass; shell fails only because the cloud lacks WebKitGTK: [run](../../HistoryTest/runs/2026-11-17_084533Z_local-ci_c32d57f/RUN.md).
- First scheduled passes on the Windows PC (10 commits, all three repos): [run](../../HistoryTest/runs/2026-11-17_085636Z_local-ci_debaf30/RUN.md). Fixes after it: [run](../../HistoryTest/runs/2026-11-17_124605Z_local-ci_dcf890c/RUN.md).
