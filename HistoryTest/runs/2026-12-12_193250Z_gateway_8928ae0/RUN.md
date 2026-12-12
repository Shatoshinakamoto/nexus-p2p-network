# 2026-12-12_193250Z_gateway_8928ae0 — Gateway Go + desktop core/app checks after Windows local-ci fixes

- **Date (UTC) / duration:** 2026-12-12T19:32:50Z / 203.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8928ae01d8ccca9d7f8b7e10f5484b52f37d8e34 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 73, failed 0, skipped 6 (packages); exit code 0; duration 203.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8928ae01d8cc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_193250Z_gateway_8928ae0`
