# 2026-12-12_123838Z_gateway_b2e46d6 — PC: go vet, Go gateway

- **Date (UTC) / duration:** 2026-12-12T12:38:38Z / 19.3 s
- **Requested by / task or thread:** claude-thread
- **Commit / branch / PR:** b2e46d62e282cdd8910283c94bd2b7192a3e3bc1 / claude/project-thread-3srx2a
- **Area / components under test:** gateway (build test)
- **Machine:** user PC (Windows)

## What was tested and why

Static check of the Go gateway at main on Windows (PRV-23 media, receipts, connectors, schedules)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 19.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b2e46d62e282` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_123838Z_gateway_b2e46d6`
