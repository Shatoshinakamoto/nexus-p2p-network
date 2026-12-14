# 2026-12-12_123635Z_gateway_1735f04 — Gateway Go package after Windows-only test fixes

- **Date (UTC) / duration:** 2026-12-12T12:36:35Z / 167.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1735f04e67d08080c431271f46ace595d6fbe392 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Full internal/gateway package on Linux after making 10 tests Windows-safe

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 4 (packages); exit code 0; duration 167.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1735f04e67d0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_123635Z_gateway_1735f04`
