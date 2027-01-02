# 2026-12-26_184348Z_node-go_b6c7939 — Windows builds under Wine after the repairs

- **Date (UTC) / duration:** 2026-12-26T18:43:48Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** b6c7939071bf7dcc678f80f14c211b18045637c2 / claude/project-thread-teq3go,PR815
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Windows test programs of the changed packages under Wine 9; the two failures are the known ones that fail only under Wine

## How it was run

GOOS=windows go test -c, then the programs in Wine

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 151, failed 2, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `b6c7939071bf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/wine.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_184348Z_node-go_b6c7939`
