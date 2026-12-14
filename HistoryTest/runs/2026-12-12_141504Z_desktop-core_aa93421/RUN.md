# 2026-12-12_141504Z_desktop-core_aa93421 — Desktop core contributor module tests

- **Date (UTC) / duration:** 2026-12-12T14:15:04Z / 2.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** aa934210b70cfb4604a1ad4a8169eeee77667429 / not recorded
- **Area / components under test:** desktop-core (unit test)
- **Machine:** cloud container

## What was tested and why

core/src/contributor.rs unit tests + account scopes

## How it was run

cargo test --lib contributor; cargo test --lib account

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 2.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `aa934210b70c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_141504Z_desktop-core_aa93421`
