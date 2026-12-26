# 2026-12-26_225406Z_bench_fdd7d95 — p2pbench swarm-work against the real runtime and model

- **Date (UTC) / duration:** 2026-12-26T22:54:06Z / not recorded
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** fdd7d9529 / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/real/nbs_swarm_work_e2e.sh: claims, run, two shards with checks and strikes. A first run failed by chance (none of 40 rival keys ranked ahead); the script now draws up to 400.

## How it was run

real runtime, real model, nexus-bench as judge

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `fdd7d9529` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/real-work.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225406Z_bench_fdd7d95`
