# 2026-12-26_170541Z_desktop-core_7e97509 — Desktop core with the refreshed setup file list

- **Date (UTC) / duration:** 2026-12-26T17:05:41Z / 18.8 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 7e97509605d6292062771583ea587efd71cbae0a / not recorded
- **Area / components under test:** desktop-core (other test)
- **Machine:** cloud container

## What was tested and why

The list is current and the core crate's tests pass with the new embedded files

## How it was run

setup_bundle.py check, cargo test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 18.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7e97509605d6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_170541Z_desktop-core_7e97509`
