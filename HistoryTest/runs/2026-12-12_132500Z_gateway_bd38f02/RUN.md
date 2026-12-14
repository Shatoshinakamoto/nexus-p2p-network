# 2026-12-12_132500Z_gateway_bd38f02 — Go gateway full suite after PRC-B-11 run-output artifacts

- **Date (UTC) / duration:** 2026-12-12T13:25:00Z / 149.9 s
- **Requested by / task or thread:** claude-thread
- **Commit / branch / PR:** bd38f0281cd8916325600498837fb173baa05f40 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 5 (packages); exit code 0; duration 149.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bd38f0281cd8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_132500Z_gateway_bd38f02`
