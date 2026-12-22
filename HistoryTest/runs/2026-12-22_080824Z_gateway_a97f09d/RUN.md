# 2026-12-22_080824Z_gateway_a97f09d — NXDB-58 network records: gateway consensus and receipt fixes, CI replay of the Go jobs on current main

- **Date (UTC) / duration:** 2026-12-22T08:08:24Z / 253.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a97f09d294aebcf9185db8a13e259ea40d35bbee (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Consensus over whole step lists, one task per logged receipt, and the vectors shared with NXDB; the whole gateway and node Go modules with the race detector

## How it was run

Go 1.27.5 as in CI, both modules side by side with -p 2: gofmt, go vet, go test -race, go build, govulncheck; then API docs and DCO checks

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 58, failed 0, skipped 15 (packages); exit code 0; duration 253.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a97f09d294ae` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_080824Z_gateway_a97f09d`
