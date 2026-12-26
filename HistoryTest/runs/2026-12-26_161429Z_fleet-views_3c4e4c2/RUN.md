# 2026-12-26_161429Z_fleet-views_3c4e4c2 — Layout, sessions and use between my machines (SHP-N12, SHP-N11): checks of the changed Go packages

- **Date (UTC) / duration:** 2026-12-26T16:14:29Z / 274.3 s
- **Requested by / task or thread:** Sheprd concepts thread (cloud), SHP-N11 and SHP-N12
- **Commit / branch / PR:** 3c4e4c27fde2787bdeff56fdee1d891dd27b86eb / claude/shp-net-views
- **Area / components under test:** fleet-views (unit test)
- **Machine:** cloud container

## What was tested and why

The new package internal/fleetview, the node's index of sessions and use, and p2pnode --view-op, with hostile members, removed devices, three processes on one file and the real programs through a relay.

## How it was run

Script in artifacts/: build, vet for Linux and Windows, gofmt, tests with the race detector, the new package ten times, gosec v2.31.0 for Linux and Windows with the repository's gate, route docs, setup file list.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 0, skipped 4 (tests); exit code 0; duration 274.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

GOSEC=<gosec v2.31.0> bash artifacts/netviews-check.sh from the top folder of the repository

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/netviews-check.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161429Z_fleet-views_3c4e4c2`
