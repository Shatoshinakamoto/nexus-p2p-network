# 2026-12-26_135344Z_split-sessions_bec0678 — Split session end to end, two stages: 11 of 11

- **Date (UTC) / duration:** 2026-12-26T13:53:44Z / not recorded
- **Requested by / task or thread:** finish-distributed-runtime-rows
- **Commit / branch / PR:** bec06785ce6f7147600491f4a11ee993aa1c4d7b / not recorded
- **Area / components under test:** split-sessions (e2e test)
- **Machine:** cloud container

## What was tested and why

Real gateway, p2pshard, head and workers on one machine, CPU, plans signed by the gateway, mTLS between the stages. The path as before this change.

## How it was run

scripts/split_session_e2e.py --split 12

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

11 of 11

## How to reproduce

docs/commands/split-session-e2e.md

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/e2e2b/gateway.log`: log of the run
- `logs/e2e2b/p2pshard.log`: log of the run
- `logs/e2e2b/results.json`: log of the run
- `logs/e2e2b/tail.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135344Z_split-sessions_bec0678`
