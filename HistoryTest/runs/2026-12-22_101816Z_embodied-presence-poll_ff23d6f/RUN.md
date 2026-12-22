# 2026-12-22_101816Z_embodied-presence-poll_ff23d6f — Presence poll capped at 5 s (ENW-PC-4 finding)

- **Date (UTC) / duration:** 2026-12-22T10:18:16Z / 6.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ff23d6f1ad9165b874f4acd61978979f57c3d096 / not recorded
- **Area / components under test:** embodied-presence-poll (integration test)
- **Machine:** cloud container

## What was tested and why

Provider with a presence check polls 5 s at most; people-first and hands e2e tests

## How it was run

go vet and go test -count=1 -v

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (tests); exit code 0; duration 6.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -count=1 ./embodiedhands ./cmd/p2phands && cd ../../P2P-AI-Gateways/Go && go test -count=1 -run Hands ./internal/gateway

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_101816Z_embodied-presence-poll_ff23d6f`
