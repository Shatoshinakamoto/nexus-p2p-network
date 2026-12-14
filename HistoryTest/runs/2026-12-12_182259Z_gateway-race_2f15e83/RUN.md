# 2026-12-12_182259Z_gateway-race_2f15e83 — Credits tests under the race detector (NEXUS-saved opt-in)

- **Date (UTC) / duration:** 2026-12-12T18:22:59Z / 70.3 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 2f15e830f8f423d593390b3c92f96d95f73318ac (plus uncommitted changes) / PR 725
- **Area / components under test:** gateway-race (unit test)
- **Machine:** cloud container

## What was tested and why

credits, NEXUS-saved credit and contributor-account ledger tests with -race

## How it was run

go test -race -count=1 -run 'Credit|NexusSaved|ServedSaved|Contributor' ./internal/gateway/

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 20, failed 0, skipped 0 (tests); exit code 0; duration 70.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go test -race -count=1 -run 'Credit|NexusSaved|ServedSaved|Contributor' ./internal/gateway/ -v

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_182259Z_gateway-race_2f15e83`
