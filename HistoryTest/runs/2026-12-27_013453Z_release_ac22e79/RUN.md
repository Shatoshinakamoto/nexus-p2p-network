# 2026-12-27_013453Z_release_ac22e79 — Test build for pre-release v0.1.0-alpha.6 from main ac22e790a (nothing published)

- **Date (UTC) / duration:** 2026-12-27T01:34:53Z / 71.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ac22e790ac1deed45a6f84777f563e950b317d57 / not recorded
- **Area / components under test:** release (build test)
- **Machine:** cloud container

## What was tested and why

Desktop installer file list and the five gateway programs of release.yml, built from a clean checkout of main ac22e790a.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (packages); exit code 0; duration 71.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ac22e790ac1d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_013453Z_release_ac22e79`
