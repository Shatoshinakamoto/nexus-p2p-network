# 2026-12-26_233653Z_release_940910b — Test build for pre-release v0.1.0-alpha.6, clean worktree (nothing published)

- **Date (UTC) / duration:** 2026-12-26T23:36:53Z / 6.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 940910bbb1d9ab74d94699c1238fd6a44c3bba85 / not recorded
- **Area / components under test:** release (build test)
- **Machine:** cloud container

## What was tested and why

Desktop installer file list and the five gateway programs of release.yml, built from a clean checkout of main 940910bbb; each program's build record names that commit, unchanged.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (packages); exit code 0; duration 6.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `940910bbb1d9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_233653Z_release_940910b`
