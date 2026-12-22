# 2026-12-22_080041Z_gateway_9e260e7 — NXDB-58 network records: gateway consensus and receipt fixes, CI replay of the Go jobs

- **Date (UTC) / duration:** 2026-12-22T08:00:41Z / 427.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9e260e7c5e9d1bb89340f713815aed4f67ee791f (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Consensus over whole step lists, one task per logged receipt, and the vectors shared with NXDB; the whole gateway and node Go modules

## How it was run

Go 1.27.5 as in CI: gofmt, go vet, go test -race, go build, govulncheck for both modules; API docs check

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 1; duration 427.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `9e260e7c5e9d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_080041Z_gateway_9e260e7`
