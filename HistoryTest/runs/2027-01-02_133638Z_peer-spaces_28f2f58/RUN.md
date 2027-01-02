# 2027-01-02_133638Z_peer-spaces_28f2f58 — Workspace tools for models and package installs (PSB-16, PSB-10)

- **Date (UTC) / duration:** 2027-01-02T13:36:38Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 28f2f58fdd1130a28fcbf4b3710669b673e740a3 / not recorded
- **Area / components under test:** peer-spaces (integration test)
- **Machine:** cloud container

## What was tested and why

Agent-run workspace tools and allow-listed package installs

## How it was run

go test, real Docker integration tests, npm test and build, setup role tests, SAST, gitleaks

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

no live provider and gateway end to end, no browser test of the new checkbox, no real model

## How to reproduce

Check out commit `28f2f58fdd11` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/h16.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_133638Z_peer-spaces_28f2f58`
