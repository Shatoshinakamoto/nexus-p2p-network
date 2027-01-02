# 2026-12-26_222229Z_gateway_82e1325 — Gateway: full suite with the race detector after the executor limit fix and merge of main

- **Date (UTC) / duration:** 2026-12-26T22:22:29Z / 369.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 82e13256b5088c1d01546a5f06c90a7a85f1cc41 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 29, failed 0, skipped 5 (packages); exit code 0; duration 369.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `82e13256b508` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_222229Z_gateway_82e1325`
