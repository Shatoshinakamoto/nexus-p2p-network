# 2026-12-22_165213Z_gateway_7666d32 — Go gateway module on Linux with the race detector, after the stop, queue, ledger and file replacement fix

- **Date (UTC) / duration:** 2026-12-22T16:52:13Z / 200.8 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 7666d32c71b7921e11aedf46900f6c4366c9cd41 / claude/net-windows-gateway-files-1797948600
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

Every package of P2P-AI-Gateways/Go with the race detector, on the branch with current main merged in: the stop that saves the last answers, the benchmark queue and the payment ledger that are closed at a stop, compaction, the replacement of files, and all older gateway tests, which now also check that no file stays open after the gateway has stopped.

## How it was run

artifacts/record_linux.sh: go test -race of every package except internal/gateway, then the test program of internal/gateway in four parts at the same time (tests A-D, E-J, K-P, Q-Z with fuzz seeds and examples). The log keeps the result marks; a failing part would print its whole log.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2200, failed 0, skipped 20 (tests); exit code 1; duration 200.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

From the repository root: bash HistoryTest/runs/<this run>/artifacts/record_linux.sh (Go 1.27.5, a C compiler for the race detector).

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/record_linux.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_165213Z_gateway_7666d32`
