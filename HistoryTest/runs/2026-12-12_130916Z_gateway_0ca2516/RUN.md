# 2026-12-12_130916Z_gateway_0ca2516 — Slice D job outputs, backupcrypt, backup runbook

- **Date (UTC) / duration:** 2026-12-12T13:09:16Z / 3.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0ca2516cfbeefb23cc417aaf47bfec107a85c1f8 (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

job_artifacts, backupcrypt AES-256-GCM, scripted backup-encrypt-restore runbook test

## How it was run

go test (backupcrypt, JobOutputs) and scripts/test_backup_runbook.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0; exit code 0; duration 3.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0ca2516cfbee` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_130916Z_gateway_0ca2516`
