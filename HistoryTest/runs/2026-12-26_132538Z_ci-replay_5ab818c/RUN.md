# 2026-12-26_132538Z_ci-replay_5ab818c — GitHub job 'Script and Compose validation' run on a cloud machine

- **Date (UTC) / duration:** 2026-12-26T13:25:38Z / 14.2 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 5ab818c4b51809a61e7e365d60cb034386fdb8eb / not recorded
- **Area / components under test:** ci-replay (unit test)
- **Machine:** cloud container

## What was tested and why

The steps of the job for scripts, API reference, licence mirrors, volunteer setup and Compose files, on the branch of the documentation site.

## How it was run

Same commands as .github/workflows/ci-cd.yml, without the PowerShell step (no pwsh here).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 248, failed 0, skipped 1 (tests); exit code 0; duration 14.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5ab818c4b518` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_132538Z_ci-replay_5ab818c`
