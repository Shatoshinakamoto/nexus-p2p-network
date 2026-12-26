# 2026-12-26_175952Z_desktop_352eaea — Desktop commands with the real p2phost: table, form, canvas

- **Date (UTC) / duration:** 2026-12-26T17:59:52Z / 7.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 352eaea17c795848f129b7d615c61d9cfb34e101 / claude/project-thread-teq3go,PR815
- **Area / components under test:** desktop (integration test)
- **Machine:** cloud container

## What was tested and why

All tests of the app's Rust side with the real p2phost: a table with a form that somebody fills in, saved files, pages, limits.

## How it was run

cargo test with ignored tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 7.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `352eaea17c79` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_175952Z_desktop_352eaea`
