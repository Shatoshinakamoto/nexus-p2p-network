# 2026-12-22_060403Z_gateway_15563c1 — NBS-27 benchmark federation: gateway and sharepkg tests with -race

- **Date (UTC) / duration:** 2026-12-22T06:04:03Z / 326.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 15563c1df18e0066b73b03c85e17bc48a763e021 (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

bench_federation.go (records shared between trusted members) and sharepkg.VerifyBenchResult against Rust-signed records, plus every other gateway and sharepkg test

## How it was run

go test -race on the gateway module and the node sharepkg package

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 6 (packages); exit code 0; duration 326.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `15563c1df18e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_060403Z_gateway_15563c1`
