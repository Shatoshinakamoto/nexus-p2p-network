# 2026-12-26_210025Z_node-go_cc68ddd — Node: vet, build, all tests with race detection after the merge with #836

- **Date (UTC) / duration:** 2026-12-26T21:00:25Z / 267.0 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** cc68ddd55d72d51a423607ced27fbd6927f1799a / claude/project-thread-1v2ag8
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

The package reader with collections, with main.

## How it was run

see command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 46, failed 0, skipped 9 (packages); exit code 0; duration 267.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_210025Z_node-go_cc68ddd`
