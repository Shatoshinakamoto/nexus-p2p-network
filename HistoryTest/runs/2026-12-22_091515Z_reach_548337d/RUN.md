# 2026-12-22_091515Z_reach_548337d — SHP-N4 signed relay directory: real p2preach binaries over loopback TLS relays

- **Date (UTC) / duration:** 2026-12-22T09:15:15Z / 18.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 548337d1efbb078de9865a3ae81e234aec5ba94b (plus uncommitted changes) / not recorded
- **Area / components under test:** reach (e2e test)
- **Machine:** cloud container

## What was tested and why

Signed relays.json end to end with the built binaries: two good relays, one dead, one wrongly pinned, serve --dial-allow-fleet, revocation on every relay, a new list version, and refused lists (older, changed, other publisher, loopback).

## How it was run

scripts/real/relay_directory_e2e.sh run as an unprivileged user (uid 65534) on one machine; relays, node and dialers are separate processes on loopback.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 18.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts/real/relay_directory_e2e.sh <folder with the built p2preach and p2pnode>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_091515Z_reach_548337d`
