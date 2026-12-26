# 2026-12-26_200412Z_train-board_e4438ed — Training board: one provider, one data key, two jobs

- **Date (UTC) / duration:** 2026-12-26T20:04:12Z / 156.4 s
- **Requested by / task or thread:** distillation thread
- **Commit / branch / PR:** e4438eddf2d56720d6cf51552df7db7dd49eed87 / not recorded
- **Area / components under test:** train-board (e2e test)
- **Machine:** cloud container

## What was tested and why

The training board now keeps a provider's data key with every claim. The whole path with the real programs and Qwen2.5-0.5B, and a second job for the same provider.

## How it was run

Gateway and p2pai built from this commit; nexus-runtime, nexus-distil and nexus-share built from nexus-engine (LTS rows, before its commit e6627d6aa); 160 rows, 40 steps, on the processor.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 156.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `e4438eddf2d5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_200412Z_train-board_e4438ed`
