# 2027-01-02_125754Z_sast_b75693d — Static security scans with p2pwitness on new main

- **Date (UTC) / duration:** 2027-01-02T12:57:54Z / 345.5 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** b75693d24b8fa0d01a90ef00b2e7b2e76c111269 / not recorded
- **Area / components under test:** sast (scan test)
- **Machine:** cloud container

## What was tested and why

bandit, semgrep and gosec for three systems, then the gate.

## How it was run

the sast job of CI, two scanners at a time

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 345.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `b75693d24b8f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_125754Z_sast_b75693d`
