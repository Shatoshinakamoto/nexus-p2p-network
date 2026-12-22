# 2026-12-22_082222Z_sast_e6ec236 — SAST gate on current main plus the NXDB-58 network record fixes

- **Date (UTC) / duration:** 2026-12-22T08:22:22Z / 0.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e6ec236d37beb55c8fcdb243e8d2cb2da056ff77 (plus uncommitted changes) / not recorded
- **Area / components under test:** sast (scan test)
- **Machine:** cloud container

## What was tested and why

High-severity findings of Bandit 1.9.4, gosec 2.30.0 and Semgrep 1.184.0 against the reviewed baseline

## How it was run

The three scanners ran as in the CI job sast on the same source tree; this step is the gate that decides

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e6ec236d37be` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_082222Z_sast_e6ec236`
