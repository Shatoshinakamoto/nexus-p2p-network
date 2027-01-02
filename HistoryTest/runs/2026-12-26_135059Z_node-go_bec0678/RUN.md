# 2026-12-26_135059Z_node-go_bec0678 — Go node: full suite with the race detector (p2pshard address book, codec, waiting line)

- **Date (UTC) / duration:** 2026-12-26T13:50:59Z / 158.8 s
- **Requested by / task or thread:** finish-distributed-runtime-rows
- **Commit / branch / PR:** bec06785ce6f7147600491f4a11ee993aa1c4d7b / not recorded
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

All Go node tests, with the new head.next, head.activation_codec and queue_wait_s checks in internal/shard/shard_test.go.

## How it was run

go test -race ./... with Go 1.27.5

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 40, failed 0, skipped 8 (packages); exit code 0; duration 158.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && GOTOOLCHAIN=go1.27.5 go test -race ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135059Z_node-go_bec0678`
