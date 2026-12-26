# 2026-12-26_202257Z_sast_c30cba9 — Static analysis as in CI

- **Date (UTC) / duration:** 2026-12-26T20:22:57Z / 329.9 s
- **Requested by / task or thread:** distillation-thread
- **Commit / branch / PR:** c30cba99351763ddd52ed7253d260a47dbdf01ec / not recorded
- **Area / components under test:** sast (scan test)
- **Machine:** cloud container

## What was tested and why

bandit, semgrep and gosec for three systems, then the gate.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 329.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c30cba993517` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_202257Z_sast_c30cba9`
