# 2026-12-26_183638Z_desktop_b6c7939 — Desktop commands with the real program after the repairs

- **Date (UTC) / duration:** 2026-12-26T18:36:38Z / 6.9 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** b6c7939071bf7dcc678f80f14c211b18045637c2 / claude/project-thread-teq3go,PR815
- **Area / components under test:** desktop (e2e test)
- **Machine:** cloud container

## What was tested and why

Tauri commands with a built p2phost, and stopping short runs when the app closes. After the repairs of the review findings

## How it was run

cargo test, then the ignored test with P2PHOST_TEST_PROGRAM

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 6.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b6c7939071bf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_183638Z_desktop_b6c7939`
