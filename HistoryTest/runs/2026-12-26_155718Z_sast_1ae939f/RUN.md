# 2026-12-26_155718Z_sast_1ae939f — SAST gate as CI runs it: Bandit 1.9.4, gosec 2.31.0 for three systems, Semgrep 1.184.0

- **Date (UTC) / duration:** 2026-12-26T15:57:18Z / 319.9 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 1ae939f41a98f9e13d69ac603738f74fd8dc737f / not recorded
- **Area / components under test:** sast (scan test)
- **Machine:** cloud container

## What was tested and why

New high-severity findings of the training board, the p2pai train commands and the licence tables against the reviewed baseline.

## How it was run

the scanners and options of the CI job sast, four at a time

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 319.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1ae939f41a98` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_155718Z_sast_1ae939f`
