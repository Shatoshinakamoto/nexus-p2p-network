# 2026-12-22_101005Z_embodied-scored-executors_255b2d4 — Scored executors for remote hands (ENW-22)

- **Date (UTC) / duration:** 2026-12-22T10:10:05Z / 192.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 255b2d4eab1c0099c86d6f755db956f4068a9d95 / not recorded
- **Area / components under test:** embodied-scored-executors (integration test)
- **Machine:** cloud container

## What was tested and why

Executor score in hands adverts, min_score at submit, p2phands flags; Windows type-check; full gateway package and node embodied + sharepkg packages

## How it was run

go vet (linux + GOOS=windows) and go test -count=1

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 34, failed 0, skipped 0 (tests); exit code 0; duration 192.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -count=1 ./cmd/p2phands ./embodiedhands ./sharepkg && cd ../../P2P-AI-Gateways/Go && go test -count=1 ./internal/gateway

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_101005Z_embodied-scored-executors_255b2d4`
