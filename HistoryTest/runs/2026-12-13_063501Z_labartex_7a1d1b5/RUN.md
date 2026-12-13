# 2026-12-13_063501Z_labartex_7a1d1b5 — ARTEX full container e2e with two local fixes (sticky bit, wall budget), static, 600 s

- **Date (UTC) / duration:** 2026-12-13T06:35:01Z / 548.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7a1d1b5bec87ffa0817694ce812a164da7df7c8e / not recorded
- **Area / components under test:** labartex (other test)
- **Machine:** user PC (Windows)

## What was tested and why

Same e2e; lab image and gateway built with local-fixes.patch (in logs/), temporary local changes that are not on the branch. The lab node was restarted after the runner so the gateway has the runner's current key.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 548.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7a1d1b5bec87` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/local-fixes.patch`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_063501Z_labartex_7a1d1b5`
