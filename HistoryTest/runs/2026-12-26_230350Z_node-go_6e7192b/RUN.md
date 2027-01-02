# 2026-12-26_230350Z_node-go_6e7192b — Node: vet, build, all tests with race detection after the merge with #840

- **Date (UTC) / duration:** 2026-12-26T23:03:50Z / 239.5 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 6e7192b0d6541c0036d0e9ab7f6dfd4844c03695 / claude/project-thread-1v2ag8
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

The package reader with collections, with main.

## How it was run

see command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 46, failed 0, skipped 9 (packages); exit code 0; duration 239.5 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_230350Z_node-go_6e7192b`
