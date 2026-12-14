# 2026-12-12_234635Z_gateway_84b8a27 — Gateway go test ./... with head-driver context-limit 400

- **Date (UTC) / duration:** 2026-12-12T23:46:35Z / 171.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 84b8a27e7ba869e6511bff6365148472b3023312 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

TestHeadDriverContextFullIs400 + full suite

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped 6 (packages); exit code 0; duration 171.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `84b8a27e7ba8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_234635Z_gateway_84b8a27`
