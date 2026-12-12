# 2026-12-12_140326Z_node-go_17b20d2 — PRC-B-01a: Go node module with numbered job events (event_seq_v1)

- **Date (UTC) / duration:** 2026-12-12T14:03:26Z / 54.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 17b20d2eb85c58fef0b1868610bc994e37c2f5d4 / not recorded
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

every Go node package test after numbered job events and the longer retry for them

## How it was run

go vet then go test, cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 7 (packages); exit code 0; duration 54.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go vet ./... && go test -count=1 ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_140326Z_node-go_17b20d2`
