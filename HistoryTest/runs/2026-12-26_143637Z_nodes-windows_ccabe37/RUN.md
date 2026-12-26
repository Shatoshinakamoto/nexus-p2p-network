# 2026-12-26_143637Z_nodes-windows_ccabe37 — Windows job of pull request 817: a test used a file name that Windows does not allow

- **Date (UTC) / duration:** 2026-12-26T14:36:37Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** ccabe377f9e43aff6618b6513e856b41e68bdd24 / PR 817
- **Area / components under test:** nodes-windows (unit test)
- **Machine:** CI runner

## What was tested and why

GitHub's job scripts/test-all (windows-latest) for the merged tree.

## How it was run

scripts/test-all.ps1 on GitHub's runner.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Gateway: 2,602 test actions passed. Node: 129 passed, 1 failed in the job's summary. The job stopped there, so the steps after the Go node did not run.

passed 2731, failed 1, skipped not counted.

## Failures and analysis

TestSkippedFilesAreReported created a file named big|<b>.py, which Windows refuses. The fault is in the test, not in the lab. The hostile name now enters through the report's own list.

## Verdict: fail

One test failed.

## How to reproduce

Run scripts/test-all.ps1 on Windows at this commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/win-tail.log`: log of the run
- `logs/win-test.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143637Z_nodes-windows_ccabe37`
