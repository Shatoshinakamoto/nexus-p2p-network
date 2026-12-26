# 2026-12-26_133403Z_desktop_df00e5e — Desktop app in Chromium: every page, pickers, search, simple view, light and dark

- **Date (UTC) / duration:** 2026-12-26T13:34:03Z / 47.7 s
- **Requested by / task or thread:** easy-use-interface
- **Commit / branch / PR:** df00e5ea / claude/project-thread-nt08zq
- **Area / components under test:** desktop (e2e test)
- **Machine:** cloud container

## What was tested and why

UIX-30 in the built view under its real Content-Security-Policy, with a mocked shell

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 47.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `df00e5ea` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_133403Z_desktop_df00e5e`
