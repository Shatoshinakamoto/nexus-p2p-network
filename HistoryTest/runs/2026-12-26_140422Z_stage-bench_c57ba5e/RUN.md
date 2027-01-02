# 2026-12-26_140422Z_stage-bench_c57ba5e — Ring all-reduce and the tensor-parallel estimate

- **Date (UTC) / duration:** 2026-12-26T14:04:22Z / not recorded
- **Requested by / task or thread:** finish-distributed-runtime-rows
- **Commit / branch / PR:** c57ba5e971a5ac7f4ef6cdf668b66c86a53af1bc (plus uncommitted changes) / not recorded
- **Area / components under test:** stage-bench (other test)
- **Machine:** cloud container

## What was tested and why

Whether splitting every matrix over the network can pay (NEXT_TODO, tensor parallelism row).

## How it was run

p2p_stage_bench --mode collectives, 2 ranks; links other than loopback are emulated by delays

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

measurement complete

## How to reproduce

docs/commands/p2p-stage-bench.md

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/coll.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_140422Z_stage-bench_c57ba5e`
