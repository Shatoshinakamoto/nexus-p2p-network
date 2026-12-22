# 2026-12-22_042755Z_embodiedpack-enw12_cbd03e2 — NXDB-58.W12: Go irreversible-step check agrees with the NXDB shared vector

- **Date (UTC) / duration:** 2026-12-22T04:27:55Z / 0.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** cbd03e2b34416593f766af8f77995570606f5cfd / not recorded
- **Area / components under test:** embodiedpack-enw12 (unit test)
- **Machine:** cloud container

## What was tested and why

embodiedpack tests incl. TestNXDBIrreversibleVectors (52 targets, segment, bad segments) written by nexus-database

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cbd03e2b3441` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_042755Z_embodiedpack-enw12_cbd03e2`
