# 2026-12-26_163020Z_fleet-signals-windows_ad3b94a — ENW-PC-7: signals between own machines, raw log

- **Date (UTC) / duration:** 2026-12-26T16:30:20Z / not recorded
- **Requested by / task or thread:** PC pass 2026-12-26
- **Commit / branch / PR:** ad3b94ace / not recorded
- **Area / components under test:** fleet-signals-windows (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Signals between own machines on Windows, and the rights of the device list file.

## How it was run

Windows 11, steps 3 to 7 on loopback with throwaway keys. Raw log of the run that 2026-12-26_143732Z_embodied-signals-windows_ad3b94a describes from a report.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Steps 3 to 6 pass, step 7 fails: fleet.json took over the rights of the drive.

passed 4, failed 1, skipped 0.

## Failures and analysis

Product fault, repaired in the same pull request (internal/fleet/keeper_windows.go).

## Verdict: partial

Signals work; the file rights needed the repair.

## How to reproduce

ENW-PC-7 at commit ad3b94ace

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/enw7.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_163020Z_fleet-signals-windows_ad3b94a`
