# 2026-12-26_222408Z_ci_9003c61 — Workflow replay: node folder repair merged with main

- **Date (UTC) / duration:** 2026-12-26T22:24:08Z / 2228.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9003c61e6e450eb205e9cb2940bf494f95c37a52 / not recorded
- **Area / components under test:** ci (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 76, failed 0, skipped 14 (packages); exit code 0; duration 2228.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9003c61e6e45` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_222408Z_ci_9003c61`
