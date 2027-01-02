# 2027-01-02_121746Z_desktop_57cfac3 — Desktop job after merging main 3c489751

- **Date (UTC) / duration:** 2027-01-02T12:17:46Z / 100.7 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 57cfac397c39fbee18d818ed9e14f1f1658ec77e (plus uncommitted changes) / claude/project-thread-1v2ag8
- **Area / components under test:** desktop (unit test)
- **Machine:** cloud container

## What was tested and why

Format, lint, tests and web page checks of the desktop app after the merge.

## How it was run

see command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 82, failed 0, skipped 0 (packages); exit code 0; duration 100.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

the command in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_121746Z_desktop_57cfac3`
