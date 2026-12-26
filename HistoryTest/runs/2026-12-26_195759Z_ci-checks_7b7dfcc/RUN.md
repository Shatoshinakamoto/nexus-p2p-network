# 2026-12-26_195759Z_ci-checks_7b7dfcc — SAST gate replay and script checks of the 9router sign-in branch

- **Date (UTC) / duration:** 2026-12-26T19:57:59Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7b7dfcc088a13bd0ce9dae37b8b145c17c1c9b1e (plus uncommitted changes) / not recorded
- **Area / components under test:** ci-checks (scan test)
- **Machine:** cloud container

## What was tested and why

No new security finding on the branch.

## How it was run

The commands of the SAST job, plus three reports that must stop the gate.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

4 of 4 gate steps as expected; all script checks passed.

passed 4, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

the gate passed the real reports and stopped the broken ones

## How to reproduce

run the SAST job

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ci.log`: log of the run
- `logs/sast.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_195759Z_ci-checks_7b7dfcc`
