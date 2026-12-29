# 2026-12-26_220653Z_node-go_0fe2211 — Shard package and the PC report after the two-shell commands

- **Date (UTC) / duration:** 2026-12-26T22:06:53Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** 0fe22117b / PR 838
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Error message texts and documents; the commands checked on the owner's PC.

## How it was run

Shard tests, vet for Windows, C++ syntax check; PC report.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See the report file.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None here. The folder forms were not run on Windows.

## Verdict: partial

Part of the Windows behaviour is not checked.

## How to reproduce

go test ./internal/shard

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/sum2.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_220653Z_node-go_0fe2211`
