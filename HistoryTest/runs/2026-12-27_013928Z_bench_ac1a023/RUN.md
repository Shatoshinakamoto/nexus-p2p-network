# 2026-12-27_013928Z_bench_ac1a023 — Benchmark kit tests with the pack tests portable

- **Date (UTC) / duration:** 2026-12-27T01:39:28Z / 0.3 s
- **Requested by / task or thread:** benchmark scoring thread
- **Commit / branch / PR:** ac1a0234f1eda0337301b1a3c34b8164eeb7dfd2 / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

scripts/test_bench_kit.py

## How it was run

python unittest on Linux; Windows itself not run here

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 15, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ac1a0234f1ed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_013928Z_bench_ac1a023`
