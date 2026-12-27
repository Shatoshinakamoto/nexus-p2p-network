# 2026-12-27_003700Z_fuzz-job_0233b93 — Fuzz job time limit check

- **Date (UTC) / duration:** 2026-12-27T00:37:00Z / 1.4 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 0233b933e424215411af81008c95691128ba30ea / claude/project-thread-teq3go
- **Area / components under test:** fuzz-job (unit test)
- **Machine:** cloud container

## What was tested and why

The check that the weekly fuzz job has time for all tests

## How it was run

scripts/test_fuzz_all.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0233b933e424` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_003700Z_fuzz-job_0233b93`
