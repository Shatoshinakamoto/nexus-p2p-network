# 2026-12-26_191633Z_fleet_020dea0 — Fleet rows SHP-N6, N7, N10 to N14 joined with main: full local replay

- **Date (UTC) / duration:** 2026-12-26T19:16:33Z / 1890.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 020dea003a9c42af664844b33a65613adb25be91 / not recorded
- **Area / components under test:** fleet (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 4, skipped 0 (tests); exit code 1; duration 1890.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `020dea003a9c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/own-rows.sh`: other evidence
- `artifacts/replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_191633Z_fleet_020dea0`
