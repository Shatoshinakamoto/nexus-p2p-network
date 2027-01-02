# 2026-12-26_183839Z_security-scan_b6c7939 — SAST gate after the repairs

- **Date (UTC) / duration:** 2026-12-26T18:38:39Z / 238.8 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** b6c7939071bf7dcc678f80f14c211b18045637c2 / claude/project-thread-teq3go,PR815
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

gosec for three systems over nodes and gateway, bandit, semgrep, against the reviewed list

## How it was run

scripts/sast_gate.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 238.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b6c7939071bf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_183839Z_security-scan_b6c7939`
