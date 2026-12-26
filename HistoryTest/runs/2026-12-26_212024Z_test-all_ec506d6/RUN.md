# 2026-12-26_212024Z_test-all_ec506d6 — Windows job of PR 829 on the owner's PC (report)

- **Date (UTC) / duration:** 2026-12-26T21:20:24Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** ec506d634 / PR 829
- **Area / components under test:** test-all (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

All stages of the Windows job for commit ec506d634.

## How it was run

A copy of scripts/test-all.ps1 that goes on after a failed stage, on the owner's PC.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See the report file.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

TestTrainProvideCarriesAJobThrough, about half the time; known fault of main, repaired by pull request 834.

## Verdict: partial

Every stage passed except one test that fails on main too.

## How to reproduce

scripts/test-all.ps1 on Windows

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/windows.txt`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_212024Z_test-all_ec506d6`
