# 2027-01-02_121952Z_fleet_9871470 — SHP-N8 borrow a sandbox box: fleetci, fleetway, p2pnode, hostapi, sandbox, reach with race detector, vet, gosec

- **Date (UTC) / duration:** 2027-01-02T12:19:52Z / 258.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 98714705bb6d53ea0d03a771a29a4899b52662d6 / claude/shp-n8
- **Area / components under test:** fleet (integration test)
- **Machine:** cloud container

## What was tested and why

p2pnode --box-op: places, owner rules, hostile requests, limits, removed devices, borrowing through a real relay with the real programs, the real p2p-nativebox

## How it was run

bash check.sh REPO GOSEC NATIVEBOX (copy in artifacts); Linux cloud container, as root

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 432, failed 0, skipped 7 (tests); exit code 0; duration 258.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `98714705bb6d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/check.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_121952Z_fleet_9871470`
