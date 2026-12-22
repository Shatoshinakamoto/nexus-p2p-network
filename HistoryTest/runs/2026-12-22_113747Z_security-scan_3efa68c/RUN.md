# 2026-12-22_113747Z_security-scan_3efa68c — Secret scan over full history with all 16 key-id fingerprints, branch as one commit

- **Date (UTC) / duration:** 2026-12-22T11:37:47Z / 85.8 s
- **Requested by / task or thread:** roadmap-audit thread (coordinator relay)
- **Commit / branch / PR:** 3efa68c425f88cb15ffbb3745df40c70ac563181 / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Replay of the CI job secret-scan on the final branch (one commit on top of main), after a fourth archived run with four more key id lines arrived on main.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 85.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `3efa68c425f8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/secret-scan-replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_113747Z_security-scan_3efa68c`
