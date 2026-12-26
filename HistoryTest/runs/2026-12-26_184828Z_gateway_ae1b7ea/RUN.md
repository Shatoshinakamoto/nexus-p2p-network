# 2026-12-26_184828Z_gateway_ae1b7ea — GitHub's Windows job on PR 829, and the gateway suite with the fix

- **Date (UTC) / duration:** 2026-12-26T18:48:28Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults thread
- **Commit / branch / PR:** ae1b7ea54 / PR 829
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

The component suite on Windows, and then the gateway with the change that answers its failure.

## How it was run

GitHub's test-all job; locally the gateway package with -race and the SAST gate at c16f6989c.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Counts are the local run, plus the one Windows failure. See summary.

passed 2133, failed 1, skipped 18.

## Failures and analysis

TestRunsEndToEnd on Windows. An error answer set a read deadline on a connection that net/http was already reading for the next request; that request then counted as abandoned. TestConnectorRunRequest failed the same way on main (ad3b94ace). Pull request 822 found the cause and wrote the change; it is taken over here unchanged with its test.

## Verdict: fail

The Windows job was red. Whether the change cures it on Windows is shown only by the next Windows job.

## How to reproduce

scripts/test-all.ps1 on Windows; the failure depends on timing.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/windows-job.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/sum.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_184828Z_gateway_ae1b7ea`
