# 2027-01-02_125439Z_release_c48336a — Pre-release test build at 3c489751c

- **Date (UTC) / duration:** 2027-01-02T12:54:39Z / 193.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c48336a7cc4be33ca21967f80f56f600c5d789f4 / not recorded
- **Area / components under test:** release (build test)
- **Machine:** cloud container

## What was tested and why

setup bundle list check and the five gateway cross builds of release.yml from a clean worktree; nothing published

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (packages); exit code 0; duration 193.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c48336a7cc4b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_125439Z_release_c48336a`
