# 2026-12-26_140332Z_desktop_3ca9080 — Desktop hosting commands with the real p2phost

- **Date (UTC) / duration:** 2026-12-26T14:03:32Z / 4.7 s
- **Requested by / task or thread:** A-10-decentralized-services
- **Commit / branch / PR:** 3ca9080fc4f2d001b349938169a83875caeead40 / 815
- **Area / components under test:** desktop (e2e test)
- **Machine:** cloud container

## What was tested and why

DSV-70, 15: save limits, lend, publish, send, check, preview, stop

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 4.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3ca9080fc4f2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_140332Z_desktop_3ca9080`
