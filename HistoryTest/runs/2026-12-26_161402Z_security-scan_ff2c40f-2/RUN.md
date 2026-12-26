# 2026-12-26_161402Z_security-scan_ff2c40f-2 — Known vulnerabilities in the node module

- **Date (UTC) / duration:** 2026-12-26T16:14:02Z / 1.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ff2c40fb817ac7faec199590865e842de521b084 / claude/project-thread-teq3go, PR 815
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

govulncheck of the Go node module; no dependency was added.

## How it was run

govulncheck with the live database.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && govulncheck ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161402Z_security-scan_ff2c40f-2`
