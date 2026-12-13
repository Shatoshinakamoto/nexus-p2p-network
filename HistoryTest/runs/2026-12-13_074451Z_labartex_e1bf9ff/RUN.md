# 2026-12-13_074451Z_labartex_e1bf9ff — ARTEX full container e2e with a local bridge fix (trim instead of reject), static, 1200 s

- **Date (UTC) / duration:** 2026-12-13T07:44:51Z / 1148.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e1bf9ff8c7c063663b08d67e0fceb7b0d07ed3db / not recorded
- **Area / components under test:** labartex (other test)
- **Machine:** user PC (Windows)

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 1148.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `e1bf9ff8c7c0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/bridge-trim.patch`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_074451Z_labartex_e1bf9ff`
