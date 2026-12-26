# 2026-12-26_130500Z_gateway_271869e — Every old fault of the gateway's stop, ledger and queue makes a test fail (pull request 773)

- **Date (UTC) / duration:** 2026-12-26T13:05:00Z / 480.0 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 271869ed1 / claude/net-windows-gateway-files-1797948600
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

Whether the new tests of internal/gateway really notice the faults that this change repairs. For each of 20 variants one old behaviour is put back, for example no lock on the ledger, no test for room on the disk, or the queue's lock held while a client is slow, and the tests for it are run. A variant counts as passed when at least one test fails.

## How it was run

artifacts/old_faults.py: go test -c with an overlay file, so the checkout is not changed, then the named tests of that variant.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

20 of 20 variants make at least one test fail. The log shows the first marks of each variant; failed tests are what this check wants to see.

passed 20, failed 0, skipped 0; duration 480.0 s.

## Failures and analysis

In the first start the last eight variants (M14 to M21) could not be built because the disk of the test machine was full. They were started again after space had been made, and the log holds both parts.

## Verdict: pass

No reason recorded.

## How to reproduce

Set G at the top of artifacts/old_faults.py to the folder P2P-AI-Gateways/Go/internal/gateway of a checkout and OUT to an empty folder, then: python3 old_faults.py.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/old_faults.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/old-faults.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_130500Z_gateway_271869e`
