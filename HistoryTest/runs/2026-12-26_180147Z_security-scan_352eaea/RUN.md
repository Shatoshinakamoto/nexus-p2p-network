# 2026-12-26_180147Z_security-scan_352eaea — SAST gate after shared tables and canvas

- **Date (UTC) / duration:** 2026-12-26T18:01:47Z / 0.2 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 352eaea17c795848f129b7d615c61d9cfb34e101 / claude/project-thread-teq3go,PR815
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Bandit, gosec for three systems (node and gateway scanned again) and Semgrep against the reviewed baseline; no new finding, one moved line.

## How it was run

scripts/sast_gate.py check

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `352eaea17c79` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_180147Z_security-scan_352eaea`
