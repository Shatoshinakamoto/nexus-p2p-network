# 2026-12-26_192429Z_node-go_c187cde — Node: the reach package again, three times, alone

- **Date (UTC) / duration:** 2026-12-26T19:24:29Z / 124.8 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** c187cde00c3a54ed76b21b28cc5d8facc8ce4148 (plus uncommitted changes) / claude/project-thread-1v2ag8
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

One subtest (a refused QUIC dial) ran out of time in 2026-12-26_191659Z_node-go_c187cde while the gateway tests ran beside it. This change does not touch the package.

## How it was run

see command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 124.8 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_192429Z_node-go_c187cde`
