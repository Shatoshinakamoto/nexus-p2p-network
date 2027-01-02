# 2026-12-26_141915Z_gateway_66fa715 — Gateway full suite with the race detector after merging main (#773)

- **Date (UTC) / duration:** 2026-12-26T14:19:15Z / 327.2 s
- **Requested by / task or thread:** Finish network distributed runtime rows
- **Commit / branch / PR:** 66fa7153db5390e7c62f190175c441fada92a459 / claude/project-thread-ubjtbh
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

The whole Go gateway after the distributed runtime rows and main at #773 were merged

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 29, failed 0, skipped 5 (packages); exit code 0; duration 327.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go; go test -race ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141915Z_gateway_66fa715`
