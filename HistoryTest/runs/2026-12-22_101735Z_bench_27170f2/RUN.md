# 2026-12-22_101735Z_bench_27170f2 — Benchmark swarm relay with jobs against a real nexus-runtime and nexus-bench (NBS-35)

- **Date (UTC) / duration:** 2026-12-22T10:17:35Z / 7.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 27170f29724f54208f90f51ed5338835ed0e0cc6 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

NBS-35: results both ways, p2pbench swarm-publish, and the job side: a job signed by nexus-bench is witnessed and queued by the gateway; nexus-bench accepts the gateway's witness and orders the job by it

## How it was run

scripts/real/nbs_swarm_relay_e2e.sh with NEXUS_BENCH_BIN; runtime and nexus-bench = nexus-engine main 39e680d9a debug builds

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 7.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `27170f29724f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_101735Z_bench_27170f2`
