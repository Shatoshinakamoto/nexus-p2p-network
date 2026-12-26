# 2026-12-26_195758Z_go_7b7dfcc — Both Go modules of the 9router sign-in branch after merging main

- **Date (UTC) / duration:** 2026-12-26T19:57:58Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7b7dfcc088a13bd0ce9dae37b8b145c17c1c9b1e (plus uncommitted changes) / not recorded
- **Area / components under test:** go (other test)
- **Machine:** cloud container

## What was tested and why

Gateway and node code of the branch together with main 6b7836c25.

## How it was run

Linux cloud container; internal/sandbox with its temp folder on disk, because /dev/shm is writable for confined jobs by design.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

28 gateway packages, every node package and internal/sandbox passed.

passed 30, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

every package ok

## How to reproduce

run the listed commands

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/go.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_195758Z_go_7b7dfcc`
