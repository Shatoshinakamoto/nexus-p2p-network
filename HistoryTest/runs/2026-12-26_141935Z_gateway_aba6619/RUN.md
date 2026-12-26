# 2026-12-26_141935Z_gateway_aba6619 — All gateway packages after the merge with main

- **Date (UTC) / duration:** 2026-12-26T14:19:35Z / not recorded
- **Requested by / task or thread:** A-10-decentralized-services
- **Commit / branch / PR:** aba6619daa1cff277d958993a9de58e93b4748eb / 815
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

The gateway with DSV batch 2 and main's new stop order together

## How it was run

go test -race ./... in P2P-AI-Gateways/Go

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cd P2P-AI-Gateways/Go && go test -race ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gw2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141935Z_gateway_aba6619`
