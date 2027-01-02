# 2026-12-26_200314Z_fleet_115d4e3 — Fleet rows: the steps that failed in 2026-12-26_191633Z_fleet_020dea0, after the fixes

- **Date (UTC) / duration:** 2026-12-26T20:03:14Z / 965.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 115d4e35b14013f8c7683b54a56a56f7a37398c8 / not recorded
- **Area / components under test:** fleet (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 2, skipped 0 (packages); exit code 1; duration 965.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `115d4e35b140` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/rerun.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_200314Z_fleet_115d4e3`
