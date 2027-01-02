# 2026-12-27_003906Z_network_1f3fb41 — PR 826 on main with 819: full test script, Go race tests, scans, desktop

- **Date (UTC) / duration:** 2026-12-27T00:39:06Z / not recorded
- **Requested by / task or thread:** Finish the spreadsheet feature rows
- **Commit / branch / PR:** 1f3fb41e06f4c4916fef896754cfe492811e617b / 826
- **Area / components under test:** network (integration test)
- **Machine:** cloud container

## What was tested and why

Before merging: the merged tree of pull request 826 and main.

## How it was run

Cloud container: scripts/test-all.sh, Go gateway race tests with verbose output, Go client, SAST, secret, dependency and script checks of ci-cd.yml, desktop core and app.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

test-all passed, 1065 required test patterns present and passing; gateway Go and desktop core pass. The count is the required patterns, not all tests.

passed 1065, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `1f3fb41e06f4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/net-core.log`: log of the run
- `logs/net-gw.log`: log of the run
- `logs/net-tauri.log`: log of the run
- `logs/net-testall.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_003906Z_network_1f3fb41`
