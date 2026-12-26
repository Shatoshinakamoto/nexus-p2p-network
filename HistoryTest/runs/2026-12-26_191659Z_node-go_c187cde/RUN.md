# 2026-12-26_191659Z_node-go_c187cde — Node: vet, build, all tests with race detection after the merge with main

- **Date (UTC) / duration:** 2026-12-26T19:16:59Z / 193.0 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** c187cde00c3a54ed76b21b28cc5d8facc8ce4148 / claude/project-thread-1v2ag8
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

The package reader with collections, with main.

## How it was run

see command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 2, skipped 0 (tests); exit code 1; duration 193.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

the command in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_191659Z_node-go_c187cde`
