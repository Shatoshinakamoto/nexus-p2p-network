# 2026-12-26_225416Z_bench_fdd7d95 — Federation check: one run did not get the second shard

- **Date (UTC) / duration:** 2026-12-26T22:54:16Z / not recorded
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** fdd7d9529 / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

Job 2: gateway B queued the job but its provider pass got no shard, and the check gave up after 60 s. Cause not found; the same code passed on the next run. The script now prints the queue of B when this happens.

## How it was run

scripts/real/nbs_fed_queue_e2e.sh

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `fdd7d9529` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/real-fed.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225416Z_bench_fdd7d95`
