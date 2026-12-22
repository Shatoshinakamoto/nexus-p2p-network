# 2026-12-22_050545Z_hub_98c8bb4 — CSH-15 community hub federation between trusted members

- **Date (UTC) / duration:** 2026-12-22T05:05:45Z / 7.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 98c8bb464db4785322b4b11c78c6f194e32eba83 / not recorded
- **Area / components under test:** hub (integration test)
- **Machine:** cloud container

## What was tested and why

hub_v1 hello feature; listings + leases relayed only between trusted members, verified at hub and receiver; never re-shared; local listing wins; equivocation refused; per-origin prune; rate and shape refusals

## How it was run

bash csh15_check.sh (also full go test -race ./... in P2P-AI-Gateways/Go: all 22 packages ok, internal/gateway 260 s)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0 (tests); exit code 0; duration 7.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash /tmp/csh15/csh15_check.sh from the repo root

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/csh15_check.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_050545Z_hub_98c8bb4`
