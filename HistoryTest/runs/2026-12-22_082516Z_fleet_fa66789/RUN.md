# 2026-12-22_082516Z_fleet_fa66789 — SHP-N1 live: real gateway and p2pnode --fleet-op over TLS

- **Date (UTC) / duration:** 2026-12-22T08:25:16Z / 0.6 s
- **Requested by / task or thread:** SHP-N1/SHP-N2 gap closure
- **Commit / branch / PR:** fa667893f8ee62adab23c505551dea72c7bcd1c9 / not recorded
- **Area / components under test:** fleet (e2e test)
- **Machine:** cloud container

## What was tested and why

genesis, add, sync, remove after a gateway restart, refusal of a removed signer and of a foreign fleet id, with the built binaries

## How it was run

artifacts/smoke.sh: both binaries built from the commit under test, throw-away certificate and key on loopback, GATEWAY_FLEET_LOG=on

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped not counted; exit code 0; duration 0.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fa667893f8ee` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/smoke.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_082516Z_fleet_fa66789`
