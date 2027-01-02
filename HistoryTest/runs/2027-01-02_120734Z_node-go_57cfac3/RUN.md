# 2027-01-02_120734Z_node-go_57cfac3 — Node: vet, build, all tests with race detection after the merge with #840

- **Date (UTC) / duration:** 2027-01-02T12:07:34Z / 374.3 s
- **Requested by / task or thread:** community-hub
- **Commit / branch / PR:** 57cfac397c39fbee18d818ed9e14f1f1658ec77e (plus uncommitted changes) / claude/project-thread-1v2ag8
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

The package reader with collections, with main.

## How it was run

see command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 1; duration 374.3 s.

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
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_120734Z_node-go_57cfac3`
