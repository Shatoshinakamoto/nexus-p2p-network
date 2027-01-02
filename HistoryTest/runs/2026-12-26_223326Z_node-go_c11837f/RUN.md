# 2026-12-26_223326Z_node-go_c11837f — internal/reach alone, three times

- **Date (UTC) / duration:** 2026-12-26T22:33:26Z / 122.4 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** c11837ff44078808efc581348eaf1acbb66cfc87 / claude/project-thread-1v2ag8
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

The package with the one failure of the node run (a refused dial ran out of time under load).

## How it was run

see command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 122.4 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_223326Z_node-go_c11837f`
