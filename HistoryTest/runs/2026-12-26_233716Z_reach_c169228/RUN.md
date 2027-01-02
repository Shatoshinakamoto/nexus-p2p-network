# 2026-12-26_233716Z_reach_c169228 — The reach tests again after one timing failure in the workflow replay

- **Date (UTC) / duration:** 2026-12-26T23:37:16Z / 56.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c1692288d27a3dfc8b02044be76cefb9c9155def / not recorded
- **Area / components under test:** reach (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (packages); exit code 0; duration 56.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c1692288d27a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_233716Z_reach_c169228`
