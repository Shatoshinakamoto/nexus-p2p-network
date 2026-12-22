# 2026-12-22_095918Z_bench_1290ad8 — Full gateway and node Go test suites after the swarm relay (NBS-35/36)

- **Date (UTC) / duration:** 2026-12-22T09:59:18Z / 248.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1290ad82594235364386e7d21bd483f9223ea03a (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

No regression: every Go package of the gateway and the node

## How it was run

go test ./... -count=1 in P2P-AI-Gateways/Go and P2P-AI-Nodes/Go

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 59, failed 0, skipped 15 (packages); exit code 0; duration 248.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1290ad825942` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_095918Z_bench_1290ad8`
