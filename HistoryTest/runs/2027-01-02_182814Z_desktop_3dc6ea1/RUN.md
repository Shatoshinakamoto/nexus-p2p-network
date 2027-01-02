# 2027-01-02_182814Z_desktop_3dc6ea1 — PR 818 after the label fix: desktop checks, browser smoke light and dark, keyboard walk, gateway race tests

- **Date (UTC) / duration:** 2027-01-02T18:28:14Z / 584.9 s
- **Requested by / task or thread:** Easy-use interfaces thread
- **Commit / branch / PR:** 3dc6ea1ead79e9983ec4f32444a563ca618c7ebf / 818
- **Area / components under test:** desktop (integration test)
- **Machine:** cloud container

## What was tested and why

The parts the first run did not reach, and the four failed browser checks, after the fix.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 248, failed 0, skipped 5 (packages); exit code 0; duration 584.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3dc6ea1ead79` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_182814Z_desktop_3dc6ea1`
