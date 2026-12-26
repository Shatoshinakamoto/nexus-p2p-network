# 2026-12-26_201144Z_train-board_1cbd66a — Training board: two jobs, the same providers and data keys (part before the training)

- **Date (UTC) / duration:** 2026-12-26T20:11:44Z / 20.7 s
- **Requested by / task or thread:** distillation-thread
- **Commit / branch / PR:** 1cbd66acf54106ff7b620b4751f08b8788e9c077 / not recorded
- **Area / components under test:** train-board (e2e test)
- **Machine:** cloud container

## What was tested and why

A provider's data key now goes with every claim. Real gateway, p2pai and nexus-engine programs; the training part was not run.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 20.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1cbd66acf541` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_201144Z_train-board_1cbd66a`
