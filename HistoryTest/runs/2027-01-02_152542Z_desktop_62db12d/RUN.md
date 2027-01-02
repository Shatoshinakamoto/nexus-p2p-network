# 2027-01-02_152542Z_desktop_62db12d — Desktop and script checks on merged main

- **Date (UTC) / duration:** 2027-01-02T15:25:42Z / 346.6 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 62db12df19457a18f432cc13c96c8714615ec592 / not recorded
- **Area / components under test:** desktop (other test)
- **Machine:** cloud container

## What was tested and why

local-ci desktop and scripts checks, plus the window smoke test

## How it was run

p2p-desk.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 52, failed 0, skipped 0 (tests); exit code 1; duration 346.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `62db12df1945` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_152542Z_desktop_62db12d`
