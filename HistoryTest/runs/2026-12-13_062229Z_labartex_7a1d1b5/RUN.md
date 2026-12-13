# 2026-12-13_062229Z_labartex_7a1d1b5 — ARTEX full container e2e with a local one-line sticky-bit fix, static, 600 s

- **Date (UTC) / duration:** 2026-12-13T06:22:29Z / 606.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7a1d1b5bec87ffa0817694ce812a164da7df7c8e / not recorded
- **Area / components under test:** labartex (other test)
- **Machine:** user PC (Windows)

## What was tested and why

Same e2e as the previous run, but the lab image was built with sticky-bit.patch (in logs/), a temporary local change that is not on the branch.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 606.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `7a1d1b5bec87` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/sticky-bit.patch`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_062229Z_labartex_7a1d1b5`
