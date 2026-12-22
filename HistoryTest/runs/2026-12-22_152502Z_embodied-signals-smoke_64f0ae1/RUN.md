# 2026-12-22_152502Z_embodied-signals-smoke_64f0ae1 — ENW-26 signals between three machines with the real gateway, p2pnode and p2phands

- **Date (UTC) / duration:** 2026-12-22T15:25:02Z / 13.7 s
- **Requested by / task or thread:** embodied network thread (ENW-26)
- **Commit / branch / PR:** 64f0ae1db2ac1b09615733ccb7df5003f90c3f33 / not recorded
- **Area / components under test:** embodied-signals-smoke (e2e test)
- **Machine:** cloud container

## What was tested and why

The whole way a person goes: start a fleet, add two machines, sync the signed device list, listen on one machine, signal from another. Checks that each signal comes once, that a stranger whose own list names one of the machines is not heard, that another fleet's id is refused, and that a machine removed from the list is neither heard nor hears.

## How it was run

scripts/embodied_signals_smoke.sh builds the three programs, starts the gateway on 127.0.0.1 (plain HTTP, loopback only) and uses one folder per machine. Random keys per run in a private temporary folder.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 13.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts/embodied_signals_smoke.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_152502Z_embodied-signals-smoke_64f0ae1`
