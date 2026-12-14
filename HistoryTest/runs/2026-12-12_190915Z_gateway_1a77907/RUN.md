# 2026-12-12_190915Z_gateway_1a77907 — Rejected POSTs keep their connection + relayed credits: whole gateway module

- **Date (UTC) / duration:** 2026-12-12T19:09:15Z / 179.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1a77907e4127537742e08ae6e26620749ed8a2d3 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

drainRejected (server.go) with reject_drain_test.go (fails without the fix: connection closed after a rejected Expect-100 POST), credits_relay_test.go, and every gateway package

## How it was run

go vet then go test, cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped 6 (packages); exit code 0; duration 179.1 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_190915Z_gateway_1a77907`
