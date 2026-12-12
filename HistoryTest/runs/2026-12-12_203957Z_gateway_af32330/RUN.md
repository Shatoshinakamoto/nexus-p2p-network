# 2026-12-12_203957Z_gateway_af32330 — Shared uploads short renewed writer lease (PC-RS-1 finding): race run of internal/uploads + whole gateway module

- **Date (UTC) / duration:** 2026-12-12T20:39:57Z / 181.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** af32330e3299b78a5aeee322cb408452012660d2 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Writer lease 90 s renewed every 30 s while a part streams; new TestSharedUploadWriterLeaseRenewsAndLapsesSoon (live write stays busy past the first lease, dead lease lapses within 90 s and completion succeeds); whole module for regressions

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 6 (packages); exit code 0; duration 181.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go vet ./... && go test -race -count=1 ./internal/uploads && go test -count=1 ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_203957Z_gateway_af32330`
