# 2026-12-26_164047Z_cpp-distributed-windows_65abad2 — Windows (MinGW, msvcrt) build of the C++ runtime under Wine 9: full ctest

- **Date (UTC) / duration:** 2026-12-26T16:40:47Z / 75.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 65abad21bdc7f735fb39ba925a846d23cb202f21 / not recorded
- **Area / components under test:** cpp-distributed-windows (unit test)
- **Machine:** cloud container

## What was tested and why

The Windows build after the checkpoint fix; the owner's PC had found that saving a checkpoint fails there

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 75.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `65abad21bdc7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_164047Z_cpp-distributed-windows_65abad2`
