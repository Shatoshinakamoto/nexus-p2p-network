# 2026-12-26_220248Z_fleet_058f6f4 — Node: Windows repairs and shared folders on main with 837; changed packages, three systems, bundle, DCO, secrets, SAST g

- **Date (UTC) / duration:** 2026-12-26T22:02:48Z / 1146.9 s
- **Requested by / task or thread:** Sheprd concepts thread (cloud)
- **Commit / branch / PR:** 058f6f497f17cd01ab1fc61e35cd5e925b259555 (plus uncommitted changes) / not recorded
- **Area / components under test:** fleet (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

artifacts/quick.sh; Go 1.27.5 with the race detector; Windows and macOS vetted only

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (packages); exit code 1; duration 1146.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `058f6f497f17` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/quick.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_220248Z_fleet_058f6f4`
