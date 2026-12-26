# 2026-12-26_135344Z_desktop-ui-smoke_bec0678 — Desktop UI smoke after the host split: 84 of 84

- **Date (UTC) / duration:** 2026-12-26T13:53:44Z / not recorded
- **Requested by / task or thread:** finish-distributed-runtime-rows
- **Commit / branch / PR:** bec06785ce6f7147600491f4a11ee993aa1c4d7b / not recorded
- **Area / components under test:** desktop-ui-smoke (e2e test)
- **Machine:** cloud container

## What was tested and why

The Tauri pages behave as before with host.ts between them and Tauri.

## How it was run

node tests/ui-smoke.mjs

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 84, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

84 of 84

## How to reproduce

cd P2P-AI-Desktop/app && npm run ui-smoke

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/uismoke.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135344Z_desktop-ui-smoke_bec0678`
