# 2026-12-22_120623Z_security-scan_42c5c3b — Secret scan over full history after restoring NBS-36

- **Date (UTC) / duration:** 2026-12-22T12:06:23Z / 86.0 s
- **Requested by / task or thread:** roadmap-audit thread (coordinator relay)
- **Commit / branch / PR:** 42c5c3b03fdcfee16afed0e397fe820015a2d580 (plus uncommitted changes) / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Replay of the CI job secret-scan on the repair branch (commit 42c5c3b03 plus the docs entries of the repair): the restored NBS-36 vectors, script, docs and bench runs must not add a finding.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 86.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `42c5c3b03fdc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/secret-scan-replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_120623Z_security-scan_42c5c3b`
