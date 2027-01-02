# 2026-12-26_130950Z_gateway_7500757 — A-10 routes: the API key decides the tenant

- **Date (UTC) / duration:** 2026-12-26T13:09:50Z / 40.3 s
- **Requested by / task or thread:** decentralized-services-thread
- **Commit / branch / PR:** 7500757cd3e7c16e0fa21ac5731bb9aa8c87f94f / claude/project-thread-teq3go
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

DSV-01: a second API key attacks the first one's previews, reservations and receipts over HTTP; reservations are bounded and end by themselves.

## How it was run

go test -race -v on one cloud Linux machine with Go 1.27.5, over a test HTTP server.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 0 (tests); exit code 0; duration 40.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go test -race -v ./internal/gateway -run 'A10|Capacity|DeployPreview|UsageReceipt|Reservation|Marketplace'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_130950Z_gateway_7500757`
