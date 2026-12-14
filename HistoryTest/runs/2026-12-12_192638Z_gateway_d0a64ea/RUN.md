# 2026-12-12_192638Z_gateway_d0a64ea — Refused bodies drained up to the listener cap: whole gateway module

- **Date (UTC) / duration:** 2026-12-12T19:26:38Z / 175.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d0a64ea30f92da20741c0a46edf1740346fccf0d / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

drainRejected now reads a refused body up to GATEWAY_MAX_BODY_BYTES (time-bounded); reject_drain_test.go adds 66 KB, 300 KB and 2 MiB refused POSTs on one kept connection and the cap/Connection: close checks; plus every gateway package

## How it was run

go vet then go test, cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped 6 (packages); exit code 0; duration 175.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go vet ./... && go test -count=1 ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_192638Z_gateway_d0a64ea`
