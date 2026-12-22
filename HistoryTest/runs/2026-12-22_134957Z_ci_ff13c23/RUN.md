# 2026-12-22_134957Z_ci_ff13c23 — CI cancel rule for main and job time limits: 9 checks

- **Date (UTC) / duration:** 2026-12-22T13:49:57Z / 0.1 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** ff13c236a69356a5b952971184239a435d38a70e / claude/ci-main-no-cancel-17979473212724
- **Area / components under test:** ci (unit test)
- **Machine:** cloud container

## What was tested and why

That a newer push no longer cancels a running CI run on main, that branches and pull requests still cancel, and that every job has a time limit.

## How it was run

Python standard library only; the workflow file is read as text. The same rule tests were run by hand against the old workflow file: 2 of 5 fail there (runs on main cancelled, desktop job without a limit).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ff13c236a693` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_134957Z_ci_ff13c23`
