# 2026-12-22_090624Z_bench_4a1bc9a — Minimum-score routing and own-model scoring: all gateway and node tests

- **Date (UTC) / duration:** 2026-12-22T09:06:24Z / 107.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4a1bc9abb8e78bfab285004146b86c6316df37e1 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

NBS-45/46: every gateway and node test, the race detector on the new tests and a fuzz run of the bundle reader

## How it was run

scripts/real/nbs_min_score_tests.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (packages); exit code 0; duration 107.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4a1bc9abb8e7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_090624Z_bench_4a1bc9a`
