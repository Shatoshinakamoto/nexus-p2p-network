# 2026-12-26_220156Z_federation_9eac6e7 — NF-PC-1: folder rights and start of the file share on Windows

- **Date (UTC) / duration:** 2026-12-26T22:01:56Z / not recorded
- **Requested by / task or thread:** Full PC test pass
- **Commit / branch / PR:** 9eac6e7c0 / not recorded
- **Area / components under test:** federation (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Test copy on A:. NF-PC-1: folder rights and start of the file share on Windows

## How it was run

Windows 11, Ryzen 9 5900X (12 cores), 96 GB, normal user, files on A:. Step file NF-PC-1.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All steps pass.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

All checks pass.

## How to reproduce

Check out commit `9eac6e7c0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/result.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_220156Z_federation_9eac6e7`
