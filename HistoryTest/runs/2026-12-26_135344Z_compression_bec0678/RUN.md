# 2026-12-26_135344Z_compression_bec0678 — Go lz4 against zstd and gzip for node answers

- **Date (UTC) / duration:** 2026-12-26T13:53:44Z / not recorded
- **Requested by / task or thread:** finish-distributed-runtime-rows
- **Commit / branch / PR:** bec06785ce6f7147600491f4a11ee993aa1c4d7b / not recorded
- **Area / components under test:** compression (other test)
- **Machine:** cloud container

## What was tested and why

Whether lz4 belongs in the Go programs (R-042).

## How it was run

Scratch Go benchmark: pierrec/lz4 v4.2.0, klauspost/compress v1.20.5, standard gzip; Markdown text of this repository in blocks of 2, 16 and 128 KB

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

measurement complete

## How to reproduce

artifacts/main_test.go with any 400 KB text file as src.txt

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/main_test.go`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/lz4bench.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135344Z_compression_bec0678`
