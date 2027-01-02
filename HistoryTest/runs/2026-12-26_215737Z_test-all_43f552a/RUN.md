# 2026-12-26_215737Z_test-all_43f552a — Windows job of PR 837 on the owner's PC (report)

- **Date (UTC) / duration:** 2026-12-26T21:57:37Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** 43f552af6 / PR 837
- **Area / components under test:** test-all (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

All stages of the Windows job for 43f552af6, then internal/lab again at ffad0ea24.

## How it was run

The Windows job on the owner's PC, going on after a failed stage.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See the report file.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

12 Go node tests (11 from main, 1 from this branch, repaired in ffad0ea24) and 1 Go client test from main.

## Verdict: partial

Red stages from main remain.

## How to reproduce

scripts/test-all.ps1 on Windows

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/win.txt`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_215737Z_test-all_43f552a`
