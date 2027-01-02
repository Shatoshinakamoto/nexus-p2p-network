# 2026-12-26_143116Z_split-sessions_52769f0 — Three stages through the gateway after merging main

- **Date (UTC) / duration:** 2026-12-26T14:31:16Z / 23.6 s
- **Requested by / task or thread:** Finish network distributed runtime rows
- **Commit / branch / PR:** 52769f024e941a6454db286f35fb0b0a80f26454 / claude/project-thread-ubjtbh
- **Area / components under test:** split-sessions (e2e test)
- **Machine:** cloud container

## What was tested and why

The real gateway, p2pshard, head and two workers with a real model: answers, resume, failover, redundant sample

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 23.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

docs/commands/split-session-e2e.md

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143116Z_split-sessions_52769f0`
