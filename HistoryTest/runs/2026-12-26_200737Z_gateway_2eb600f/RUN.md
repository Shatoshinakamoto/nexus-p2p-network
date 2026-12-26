# 2026-12-26_200737Z_gateway_2eb600f — The second fault branch with main 6b7836c25

- **Date (UTC) / duration:** 2026-12-26T20:07:37Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** 2eb600fe5 / PR 829
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Main got pull request 825; the merged tree was tested where it changed. The second Windows run of GitHub is recorded with it.

## How it was run

Gateway suites with -race, conformance, script job, SAST gate locally.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are the local gateway suites. Conformance 129 of 129. See summary.

passed 2630, failed 0, skipped 20.

## Failures and analysis

GitHub's Windows job (commit e1783b9ad) stopped at TestGatewaysOnOneLedgerTakeTurns: three writers without a pause, and the file lock has no queue, so one lost the draw for 5 seconds on the slow disk. The test now waits up to a minute; the limit itself has its own test.

## Verdict: pass

All local checks pass. The Go node's tests were not run on Windows for this tree.

## How to reproduce

go test -race ./... in P2P-AI-Gateways/Go; scripts/test-all.ps1 on Windows.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/sast.log`: log of the run
- `logs/scripts.log`: log of the run
- `logs/windows-job-2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/sum.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_200737Z_gateway_2eb600f`
