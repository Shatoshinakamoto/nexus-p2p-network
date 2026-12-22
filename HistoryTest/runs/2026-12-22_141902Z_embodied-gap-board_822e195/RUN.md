# 2026-12-22_141902Z_embodied-gap-board_822e195 — ENW-29 gap board with reports about one intent, ENW-36 one key is one voice

- **Date (UTC) / duration:** 2026-12-22T14:19:02Z / 218.5 s
- **Requested by / task or thread:** embodied network thread (ENW-29, ENW-36)
- **Commit / branch / PR:** 822e195e5a72d4fa27f75ff6227a8c4b97b981bc / not recorded
- **Area / components under test:** embodied-gap-board (integration test)
- **Machine:** cloud container

## What was tested and why

ENW-29: the commons reads which intents a pack's signed skills carry, takes replay reports about one intent, and lists which published 'cannot do yet' gaps are closed by which pack. ENW-36: a fault found on the way. App version labels are free text and each one counted as a vote, so one key with 32 labels lifted a pack's score from 0.21 to 0.89 and could fill the version list so that real versions were refused. The run covers the whole gateway package and the pack reader, with the race detector for the new and changed parts.

## How it was run

Whole gateway package without the race detector (as in earlier runs of this thread), then the commons, gap, consensus, hub bridge and NXDB vector tests of the gateway and the whole embodiedpack package with the race detector. Go standard library only. The tests move the commons' clock instead of waiting. The intent vector pack was written by nexus-database (b5f1cb8).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (packages); exit code 1; duration 218.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

(cd P2P-AI-Gateways/Go && go test -count=1 ./internal/gateway && go test -race -count=1 ./internal/gateway -run 'Commons|Gap|Intent|Consensus|NXDB') && (cd P2P-AI-Nodes/Go && go test -race -count=1 ./embodiedpack ./embodiedscope)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_141902Z_embodied-gap-board_822e195`
