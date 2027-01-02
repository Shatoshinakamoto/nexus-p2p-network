# 2026-12-26_164637Z_sast_65abad2 — SAST gate after merging main 817 and 827: 0 new findings

- **Date (UTC) / duration:** 2026-12-26T16:46:37Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 65abad21bdc7f735fb39ba925a846d23cb202f21 / not recorded
- **Area / components under test:** sast (scan test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

Bandit, gosec 2.31.0 for three systems and Semgrep as in ci-cd.yml, then scripts/sast_gate.py check

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `65abad21bdc7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_164637Z_sast_65abad2`
