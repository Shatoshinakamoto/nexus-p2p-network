# 2026-12-26_143637Z_node-go_728d9d0 — Lab tests after the repair of the Windows file name

- **Date (UTC) / duration:** 2026-12-26T14:36:37Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** 728d9d0724e034acaa1fadc9f43ba3f8554f7376 / PR 817
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

The repaired test and the rest of its package. The merge of main before it brought only site pages, documents and records.

## How it was run

go test -race on Linux; go vet for Windows.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

The package internal/lab passes (counted as one). Windows itself is checked by GitHub's job after the push.

passed 1, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

The package passes.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -race ./internal/lab

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/lab.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143637Z_node-go_728d9d0`
