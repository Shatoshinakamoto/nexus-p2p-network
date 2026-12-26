# 2026-12-26_131500Z_gateway_d2ba2c1 — The gateway package on Linux after pull request 812 came in from main (pull request 773)

- **Date (UTC) / duration:** 2026-12-26T13:15:00Z / 98.0 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** d2ba2c173 / claude/net-windows-gateway-files-1797948600
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

internal/gateway once more, because main changed files of this package after the full run on 271869ed1 (pause and resume of a sandbox, workspace limits, two helpers moved to the agent package).

## How it was run

artifacts/linux_parts.sh, without the race detector: the test program in four parts at the same time. The log keeps the result marks. The packages agent, replacefile, filelock, gatewayrun and cmd passed as well (go test, all ok).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1,836 passed, 0 failed, 18 skipped. The full run with the race detector is 2026-12-26_125917Z_gateway_271869e.

passed 1836, failed 0, skipped 18; duration 98.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

From the repository root: set D in artifacts/linux_parts.sh to P2P-AI-Gateways/Go of the checkout, then bash linux_parts.sh <log prefix>.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/linux_parts.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/merged-linux.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_131500Z_gateway_d2ba2c1`
