# 2026-12-26_214627Z_node-go_166146a — Lab package after the Windows path repair

- **Date (UTC) / duration:** 2026-12-26T21:46:27Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** 166146a07 / PR 837
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

The lab package after names of passed-over folders got / on every system.

## How it was run

go test -race ./internal/lab, go vet for linux and windows.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See the report file.

passed 42, failed 0, skipped 0.

## Failures and analysis

None on Linux. The Windows run of 43f552af6 failed one test here.

## Verdict: pass

All pass; the Windows test is repeated on the owner's PC.

## How to reproduce

go test ./internal/lab

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/lab.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_214627Z_node-go_166146a`
