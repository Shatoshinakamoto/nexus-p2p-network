# `scripts/local_ci.py`

## Purpose

Runs the project's checks on a machine the owner controls and posts the results to GitHub pull requests
as commit statuses, because GitHub Actions cannot start jobs on this account. Design and threat model:
[features/local-ci.md](../features/local-ci.md). Configuration keys:
[configuration/local-ci.md](../configuration/local-ci.md).

**Privileges:** a normal, non-admin user. It needs no elevation and must not be run elevated: checks would
then run elevated too (NIST AC-6).

## Synopsis

```
python scripts/local_ci.py [--config FILE] once [--dry-run] [--repo OWNER/REPO] [--check NAME]
                                                [--sha SHA] [--force] [--max N]
python scripts/local_ci.py [--config FILE] check-config
python scripts/local_ci.py [--config FILE] status
python scripts/local_ci.py [--config FILE] print-task [--every-min 5-240] [--task-name NAME]
```

## Subcommands and options

| Option | Applies to | Type / default | What it does | Security note |
|---|---|---|---|---|
| `--config FILE` | all | path, default `scripts/local-ci.json` next to the script | configuration to load; may also be given after `once` / `print-task` | use a file from the runner's own checkout, never from a commit under test |
| `once` | | | one pass: discover main and open PRs, check new commits, post statuses | |
| `--dry-run` | once | flag, off | run the checks but post nothing (the would-be statuses go to the audit log) | safe for trying a config |
| `--repo OWNER/REPO` | once | string, all repos | only this repository (validated `owner/repo`) | |
| `--check NAME` | once | string, all checks | only this check | the summary status then covers only this check |
| `--sha SHA` | once | 40 lowercase hex | only this commit; it must still be main or an open PR head | arbitrary SHAs are refused, so the PR filters still apply |
| `--force` | once | flag, off | re-check commits already in `state.json` | |
| `--max N` | once | 1-50, config value | commits per pass for this pass | |
| `check-config` | | | validate the config, list the checks this OS runs and tools missing from PATH | |
| `status` | | | print the 30 newest recorded results | |
| `print-task` | | | **print** (not run) the `schtasks` line that runs `once` every N minutes | the task is per-user, `/RL LIMITED` (no elevation), `/IT` (only while logged on, no stored password); runs `pythonw.exe` so no window opens |
| `--every-min` | print-task | 5-240, 15 | task interval | |
| `--task-name` | print-task | string, `P2P-AI local checks` | task name | |

Third-party commands it calls (no flags from users reach them):

- `gh api` ([manual](https://cli.github.com/manual/gh_api)): `GET repos/{repo}/pulls?state=open...`,
  `GET repos/{repo}/branches/{branch}`, `-X POST repos/{repo}/statuses/{sha} -f state= -f context= -f description=`.
  No Actions endpoints are used.
- `git` ([docs](https://git-scm.com/docs)): `init --bare`, `remote add/set-url`, `fetch --no-tags --force`,
  `worktree add --detach --force`, `checkout --detach --force`, `clean -ffdxq`, `rev-parse`, `cat-file -e`.
  Every call gets `-c core.hooksPath=<null device>` (hooks never run), `-c protocol.allow=never` plus
  https/file only, and with `use_gh_credentials` the credential helper `gh auth git-credential`.
  `clean -ffdx` deletes untracked and ignored files **in the checker's own worktree only**.
  When a `.gitattributes` file differs from the commit checked before, the reused worktree also runs
  `diff --quiet <prev> <sha> -- .gitattributes`, `rm -r -q --cached .` and `reset -q --hard <sha>`, so it gets the same
  bytes as a fresh clone (Git does not rewrite unchanged files when only the attributes change).
- `schtasks` (printed only, [docs](https://learn.microsoft.com/windows-server/administration/windows-commands/schtasks-create)):
  `/Create /TN /SC MINUTE /MO /RL LIMITED /IT /F /TR`, `/Delete /TN /F`. Do not add `/RL HIGHEST` or `/RU SYSTEM`.

## Environment variables

Reads none of its own. Children get only an allow-listed set (PATH, TEMP, USERPROFILE, CARGO_HOME, GOPATH,
proxy settings and similar, see `ENV_ALLOW` in the script) plus `CI=true`, `LOCAL_CI=1`,
`CARGO_TARGET_DIR` (per-repo cache) and the check's `env` block. `GH_TOKEN`, `GITHUB_TOKEN` and other
variables are not passed on.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | pass completed (checks may have failed: see the statuses) |
| 2 | bad configuration or bad option, or `gh`/`git` missing |
| 3 | another pass holds the lock |

## Output

UTC-stamped lines on stdout, also appended to `<workdir>/local-ci.log`. One folder per checked commit
under `<workdir>/runs/` with `<check>.log` and `summary.json`.

## Examples

```
# Basic: see what would run here
python scripts\local_ci.py check-config

# Common: one pass without posting, then for real
python scripts\local_ci.py once --dry-run --max 1
python scripts\local_ci.py once

# Advanced: re-run one check on one PR head
python scripts\local_ci.py once --repo Shatoshinakamoto/nexus-p2p-ide --check core --sha <40-hex> --force

# Schedule it (prints the command; you run it)
python scripts\local_ci.py print-task --every-min 15
```

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| A log starts with `note: scripts/local-ci.json of this commit differs`; for example three `test_manager_control` icon tests are skipped and the gate fails | The runner uses the check list of its own checkout, and that is older than main. Review the change, then run `git pull` in the runner's checkout. The icon tests need Pillow, which the list installs since 2026-12-25 |
| `test-all needs Pillow in the Python it uses` | The same cause, or `test-all` started by hand. Run the command it prints |
| Every pass exits 1 and `local-ci.log` gets no new lines; a manual `once` ends in `UnicodeDecodeError: 'charmap' codec` then `'NoneType' object has no attribute 'strip'` | Before 2026-12-05 the script decoded `gh` and `git` output with the Windows code page, so a PR title with a character such as an en dash (`–`) stopped every pass. Fixed by decoding as UTF-8 (unreadable bytes become `�`). Update the runner clone to main (`git fetch --depth 1 origin main && git reset --hard origin/main` in `runner`) |
| `another local-ci pass is running` | A pass holds `lock`; wait, or after a reboot check the PID in `lock` is gone and delete it |
