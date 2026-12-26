# 2026-12-26_160645Z_gateway_4726138 — Go gateway: the full test suite

- **Date (UTC) / duration:** 2026-12-26T16:06:45Z / 226.6 s
- **Requested by / task or thread:** Build peer sandboxes and tool controls
- **Commit / branch / PR:** 4726138ceb4b7866c93bdc245e9a03af921ffb0f / 822
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

All packages of the gateway after the new refusal sentence for saved copies.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 28, failed 0, skipped 5 (packages); exit code 0; duration 226.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4726138ceb4b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_160645Z_gateway_4726138`
