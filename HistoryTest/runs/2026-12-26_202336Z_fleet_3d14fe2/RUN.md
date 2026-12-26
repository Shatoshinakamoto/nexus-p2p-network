# 2026-12-26_202336Z_fleet_3d14fe2 — Fleet rows after joining main: Go packages with the race detector, bundle list, scanners

- **Date (UTC) / duration:** 2026-12-26T20:23:36Z / 510.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3d14fe20748fd109e91173e35e973293dee74121 / not recorded
- **Area / components under test:** fleet (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (packages); exit code 0; duration 510.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3d14fe20748f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/rerun.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_202336Z_fleet_3d14fe2`
