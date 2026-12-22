# 2026-12-22_074141Z_gateway_e2915ab — SHP-N2: Go gateway module still builds and its relay/reach tests pass with the changed reach package

- **Date (UTC) / duration:** 2026-12-22T07:41:41Z / 80.5 s
- **Requested by / task or thread:** SHP-N2 relay dial allow-list
- **Commit / branch / PR:** e2915ab0b / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

P2P-AI-Gateways/Go imports the node module's reach package (replace directive) for its volunteer relay and in-process reach agent; this run checks gofmt, go vet ./..., go build ./... and the gateway's relay and reach tests with the race detector after the SHP-N2 change. The gateway's own code is unchanged.

## How it was run

GOTOOLCHAIN=go1.27.5; toolchain gofmt -l .; go vet ./...; go build ./...; go test -race -count=1 -run 'Reach|Relay' ./internal/gateway/ in P2P-AI-Gateways/Go.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 40, failed 0, skipped 1 (tests); exit code 0; duration 80.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e2915ab0b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_074141Z_gateway_e2915ab`
