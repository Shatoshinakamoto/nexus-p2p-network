# 2026-12-27_012754Z_node-go_3b0972b — CI job store and browser fetch after the Windows test fixes

- **Date (UTC) / duration:** 2026-12-27T01:27:54Z / 299.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3b0972b251047c682d56077ec9fdbb56c665b7d4 / not recorded
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

fleetci and webrunner with the race detector, three times; vet for Windows too.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (packages); exit code 0; duration 299.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3b0972b25104` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_012754Z_node-go_3b0972b`
