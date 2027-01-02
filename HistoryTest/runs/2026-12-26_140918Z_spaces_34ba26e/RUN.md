# 2026-12-26_140918Z_spaces_34ba26e — Static analysis and Dockerfile pins

- **Date (UTC) / duration:** 2026-12-26T14:09:18Z / 1.7 s
- **Requested by / task or thread:** Build peer sandboxes and tool controls
- **Commit / branch / PR:** 34ba26e042f3a4f65f6c0c82f0f8f91a7258b263 (plus uncommitted changes) / not recorded
- **Area / components under test:** spaces (scan test)
- **Machine:** cloud container

## What was tested and why

Bandit, gosec (Linux, Windows, macOS) and Semgrep through the gate of CI; Dockerfile pins.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `34ba26e042f3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_140918Z_spaces_34ba26e`
