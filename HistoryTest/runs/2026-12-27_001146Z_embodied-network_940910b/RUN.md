# 2026-12-27_001146Z_embodied-network_940910b — Windows PC: ENW-PC-7 recheck and the shared API cases on both gateways (result as reported)

- **Date (UTC) / duration:** 2026-12-27T00:11:46Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 940910bbb1d9ab74d94699c1238fd6a44c3bba85 / not recorded
- **Area / components under test:** embodied-network (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

ENW-PC-7 step 7 (rights of the device list file) and the shared API cases on the go and dts gateways.

## How it was run

Run by the project's PC test pass; steps of the embodied network PC list.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

ENW-PC-7 complete. Both gateways: 129 of 129 shared cases passed, none skipped, quota.exceeded and usage.own included. --only usage failed on both (usage.own needs quota.first-request); --fleet-op devices with --config is refused. No log files were passed on with this report.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `940910bbb1d9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_001146Z_embodied-network_940910b`
