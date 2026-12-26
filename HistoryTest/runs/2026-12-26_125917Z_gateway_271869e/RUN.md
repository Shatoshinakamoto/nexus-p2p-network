# 2026-12-26_125917Z_gateway_271869e — Go gateway module on Linux with the race detector, with main of 2026-12-26 merged in (pull request 773)

- **Date (UTC) / duration:** 2026-12-26T12:59:17Z / 177.0 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 271869ed1 / claude/net-windows-gateway-files-1797948600
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

Every package of P2P-AI-Gateways/Go with the race detector. The branch makes the gateway finish and record its last requests at a stop, finishes and records every charge that has begun, lets two gateways take turns on the payment ledger, keeps slow clients away from the lock of the benchmark queue, and checks a whole list of connectors before it asks the first service. All gateway tests also check that no file stays open after the gateway has stopped.

## How it was run

artifacts/record_linux.sh: go test -race of every package except internal/gateway, then the test program of internal/gateway in four parts at the same time (tests A-D, E-J, K-P, Q-Z with fuzz seeds and examples). The log keeps the result marks; a failing part would print its whole log. Skipped tests need a real Redis, a real runtime or a client program that is not installed here, or run only as a helper of another test.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

2,169 passed, 0 failed, 20 skipped, no data race, 177 seconds. Packages marked (cached) had passed with the same files in the same Go build cache shortly before.

passed 2169, failed 0, skipped 20; duration 177.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

From the repository root: bash HistoryTest/runs/<this run>/artifacts/record_linux.sh (Go 1.27.5, a C compiler for the race detector).

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/record_linux.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/both.linux.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_125917Z_gateway_271869e`
