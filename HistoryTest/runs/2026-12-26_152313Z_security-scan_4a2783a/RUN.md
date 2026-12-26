# 2026-12-26_152313Z_security-scan_4a2783a — govulncheck of the gateway and the node module

- **Date (UTC) / duration:** 2026-12-26T15:23:13Z / 5.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4a2783a3b9a44774165b41328dfe3d77ac66182c (plus uncommitted changes) / claude/project-thread-teq3go
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Known vulnerabilities in code that is reached, live database

## How it was run

govulncheck v1.9.0 on Go 1.27.5

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 5.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd MODULE && govulncheck ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_152313Z_security-scan_4a2783a`
