# 2026-12-22_101743Z_bench_27170f2 — Swarm job relay and Go job/witness reader, race detector, plus full gateway and node suites (NBS-35)

- **Date (UTC) / duration:** 2026-12-22T10:17:43Z / 323.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 27170f29724f54208f90f51ed5338835ed0e0cc6 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

NBS-35 job side: settings fail closed, witness only for valid recent jobs, accept only allowed keys and listed models, no double queueing; Go reader against Rust-written records; no regression in any Go package

## How it was run

go test -race on TestBenchSwarm and sharepkg, then go test ./... in the gateway and the node module

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 63, failed 0, skipped 14 (packages); exit code 0; duration 323.9 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_101743Z_bench_27170f2`
