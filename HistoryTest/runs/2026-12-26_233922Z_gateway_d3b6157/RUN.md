# 2026-12-26_233922Z_gateway_d3b6157 — Cause and repair of the unsteady TestContextPoolEmbeddings

- **Date (UTC) / duration:** 2026-12-26T23:39:22Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** d3b6157a5 / context pool test repair
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

A test-only repair.

## How it was run

Reproduced with a pause, then repeated runs with the race detector.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See the report file.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None after the repair.

## Verdict: pass

Cause reproduced; repeats pass on Linux.

## How to reproduce

go test -race -count=200 -run '^TestContextPoolEmbeddings$' ./internal/gateway

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/sum.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_233922Z_gateway_d3b6157`
