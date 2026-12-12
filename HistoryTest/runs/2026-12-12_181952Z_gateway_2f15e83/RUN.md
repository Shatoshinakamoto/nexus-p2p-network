# 2026-12-12_181952Z_gateway_2f15e83 — Gateway package after NEXUS-saved credits opt-in

- **Date (UTC) / duration:** 2026-12-12T18:19:52Z / 174.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 2f15e830f8f423d593390b3c92f96d95f73318ac (plus uncommitted changes) / PR 725
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Whole Go gateway module (go vet + go test ./...) after adding GATEWAY_CREDITS_NEXUS_SAVED, merged with main 41a872dd

## How it was run

cd P2P-AI-Gateways/Go && go vet ./... && go test -count=1 ./...

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped 0 (packages); exit code 0; duration 174.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_181952Z_gateway_2f15e83`
