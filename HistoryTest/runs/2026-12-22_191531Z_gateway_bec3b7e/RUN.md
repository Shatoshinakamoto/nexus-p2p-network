# 2026-12-22_191531Z_gateway_bec3b7e — Go gateway module on Linux with the race detector, after the review of the Windows repair (pull request 773)

- **Date (UTC) / duration:** 2026-12-22T19:15:31Z / 222.4 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** bec3b7ec04d07ca1956f15001fcd6a73d0592936 / claude/net-windows-gateway-files-1797948600
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

Every package of P2P-AI-Gateways/Go with the race detector, on the branch with current main merged in. New since the run of 16:56 UTC: a charge that has begun is finished and recorded also when the client leaves, the job panics or the gateway stops; before each charge the gateway tests whether the disk has room for the records; two gateways take turns on the payment ledger (new package internal/filelock); slow clients hold neither the benchmark queue nor the stop. All older gateway tests also check that no file stays open after the gateway has stopped.

## How it was run

artifacts/record_linux.sh: go test -race of every package except internal/gateway, then the test program of internal/gateway in four parts at the same time (tests A-D, E-J, K-P, Q-Z with fuzz seeds and examples). The log keeps the result marks; a failing part would print its whole log.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2029, failed 0, skipped 20 (tests); exit code 0; duration 222.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

From the repository root: bash HistoryTest/runs/<this run>/artifacts/record_linux.sh (Go 1.27.5, a C compiler for the race detector).

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/record_linux.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_191531Z_gateway_bec3b7e`
