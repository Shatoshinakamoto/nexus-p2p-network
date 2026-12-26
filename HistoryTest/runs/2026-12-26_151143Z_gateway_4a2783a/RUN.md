# 2026-12-26_151143Z_gateway_4a2783a — Go gateway: all packages, with unit prices, web research and the provider directory

- **Date (UTC) / duration:** 2026-12-26T15:11:43Z / 297.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4a2783a3b9a44774165b41328dfe3d77ac66182c (plus uncommitted changes) / claude/project-thread-teq3go
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Every test of P2P-AI-Gateways/Go after DSV-22 to 26, 80 and 91

## How it was run

go test -race over all packages; nodes, websites, models and the payment service are test doubles in the same process

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 29, failed 0, skipped 5 (packages); exit code 0; duration 297.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go test -race ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_151143Z_gateway_4a2783a`
