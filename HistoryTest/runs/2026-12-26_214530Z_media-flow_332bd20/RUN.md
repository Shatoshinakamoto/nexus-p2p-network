# 2026-12-26_214530Z_media-flow_332bd20 — Gateway and node tests after the snapshot list fix

- **Date (UTC) / duration:** 2026-12-26T21:45:30Z / 350.3 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 332bd2069033a4d83c07a2a5fd3e154380b8577c / claude/project-thread-teq3go
- **Area / components under test:** media-flow (unit test)
- **Machine:** cloud container

## What was tested and why

All Go tests of both modules, after one list in a test was brought up to date

## How it was run

go test of both modules

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 1; duration 350.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `332bd2069033` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_214530Z_media-flow_332bd20`
