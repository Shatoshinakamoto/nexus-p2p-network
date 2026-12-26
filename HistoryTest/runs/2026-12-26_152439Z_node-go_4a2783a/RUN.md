# 2026-12-26_152439Z_node-go_4a2783a — Windows builds of the new packages, run with Wine 9

- **Date (UTC) / duration:** 2026-12-26T15:24:39Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4a2783a3b9a44774165b41328dfe3d77ac66182c (plus uncommitted changes) / claude/project-thread-teq3go
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Limits file, hosting, web runner, web research, unit prices and directory as Windows programs

## How it was run

GOOS=windows go test -c, then run with Wine 9. This is not a real Windows computer

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

101 passed, 1 failed

passed 101, failed 1, skipped not counted.

## Failures and analysis

TestPublishStopsOnSecretsAndLinks fails under Wine only, as before this change; the Windows job of GitHub Actions runs it on real Windows

## Verdict: partial

No reason recorded.

## How to reproduce

GOOS=windows go test -c ./PACKAGE; wine PACKAGE.test.exe

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/wine.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_152439Z_node-go_4a2783a`
