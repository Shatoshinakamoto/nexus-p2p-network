# 2026-12-26_133440Z_gateway_23597fd — Whole gateway module with the race detector after the safety and trust fixes

- **Date (UTC) / duration:** 2026-12-26T13:34:40Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults
- **Commit / branch / PR:** 23597fd0b77c40afbe8c9ad4a05d65caa2737c72 / claude/project-thread-asvsel
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Every test of the Go gateway after the fixes of 2026-12-26 (docs/SECURITY-LOG.md), with the tests written for each fix.

## How it was run

Go 1.27.5, race detector on; the package internal/gateway was built once and run in three parts side by side by test name, the other packages in a fourth part. gofmt and go vet found nothing.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

2,489 passed, 19 skipped (they need a program or service that this container does not have), 0 failed.

passed 2489, failed 0, skipped 19.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `23597fd0b77c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gateway-go-tests.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_133440Z_gateway_23597fd`
