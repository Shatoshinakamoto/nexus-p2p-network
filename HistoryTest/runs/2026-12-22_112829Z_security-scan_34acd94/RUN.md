# 2026-12-22_112829Z_security-scan_34acd94 — Secret scan over full history after reviewing 12 key-id findings in archived reach runs

- **Date (UTC) / duration:** 2026-12-22T11:28:29Z / 82.1 s
- **Requested by / task or thread:** roadmap-audit thread (coordinator relay)
- **Commit / branch / PR:** 34acd9435fc16438c51d976b23c0f4262d69d8ee (plus uncommitted changes) / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Replay of the CI job secret-scan with the twelve new .gitleaksignore fingerprints in the working tree. Before the change the same command reported 12 leaks (generic-api-key) in three archived reach runs.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 82.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `34acd9435fc1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/secret-scan-replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_112829Z_security-scan_34acd94`
