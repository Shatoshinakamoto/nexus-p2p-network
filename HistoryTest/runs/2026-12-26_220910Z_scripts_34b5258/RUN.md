# 2026-12-26_220910Z_scripts_34b5258 — Script tests after the access-list repair

- **Date (UTC) / duration:** 2026-12-26T22:09:10Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** 34b525811 / PR 838
- **Area / components under test:** scripts (unit test)
- **Machine:** cloud container

## What was tested and why

p2p.py and release-pc.ps1 reset existing entries first.

## How it was run

Script unit tests; PowerShell is checked by reading its order only.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See the report file.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

See the report file.

## Verdict: partial

Not run on Windows.

## How to reproduce

python3 -I scripts/test_p2p_runner.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/sum3.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_220910Z_scripts_34b5258`
