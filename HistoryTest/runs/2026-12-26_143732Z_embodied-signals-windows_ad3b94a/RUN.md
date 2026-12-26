# 2026-12-26_143732Z_embodied-signals-windows_ad3b94a — ENW-PC-7: signals between own machines on Windows; rights of the device list file

- **Date (UTC) / duration:** 2026-12-26T14:37:32Z / not recorded
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** ad3b94ace / not recorded
- **Area / components under test:** embodied-signals-windows (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Signals (ENW-26) between machines on Windows, and who may use the two files.

## How it was run

Written steps, three machines in folders on one PC. The log is the coordinator's report; the raw output was not handed over.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Steps 3 to 6 pass, step 7 fails for fleet.json. Shared API cases on this older commit: Go 129 of 129, decentralized 127 of 129.

passed 6, failed 1, skipped 0.

## Failures and analysis

fleet.json takes over the rights of its folder (product fault, repaired in internal/fleet/keeper_windows.go after this run). The two API cases are the monthly cap of the decentralized gateway, repaired in the same pull request.

## Verdict: fail

Step 7 did not give what the steps ask for.

## How to reproduce

The steps of ENW-PC-7 at commit ad3b94ace

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/pc7.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143732Z_embodied-signals-windows_ad3b94a`
