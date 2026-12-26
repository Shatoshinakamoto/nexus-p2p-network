# 2026-12-26_212025Z_gateway_e6fca78 — Final tree of the second fault branch, main fdd4e6554 merged

- **Date (UTC) / duration:** 2026-12-26T21:20:25Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** e6fca78a4 / PR 829
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

The tree that is pushed: main pull requests 833, 835 and 836 came in after the Windows run of ec506d634.

## How it was run

Gateway and Go node suites with -race, SAST gate.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See the report file.

passed 4647, failed 0, skipped 39.

## Failures and analysis

None.

## Verdict: pass

All pass on Linux.

## How to reproduce

go test -race ./... in P2P-AI-Gateways/Go and P2P-AI-Nodes/Go

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/cloud.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_212025Z_gateway_e6fca78`
