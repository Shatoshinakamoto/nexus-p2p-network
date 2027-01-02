# 2027-01-02_184853Z_bench_d0595c2 — Low-priority runner is low from its start

- **Date (UTC) / duration:** 2027-01-02T18:48:53Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d0595c26b / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

TestRunnerGroupAndPriority turned red now and then: the priority was lowered after the start

## How it was run

go test of benchprov and p2pbench (200 repeats and with the race detector); the old code with a 200 ms pause before lowering; the new code with the lowering removed; replay of the go (nodes), scripts and sast jobs

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

New code passes. The test fails on the old code with the pause and on the new code without the lowering. Replay: 31 steps passed, 0 failed, 1 not run (PowerShell).

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `d0595c26b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/record.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_184853Z_bench_d0595c2`
