# 2026-12-26_141638Z_ci-replay_12ac6df — CI job 'Script and Compose validation', replayed before the push

- **Date (UTC) / duration:** 2026-12-26T14:16:38Z / 14.6 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 12ac6dfef99250d649fb0171a5b8e42833062a55 / not recorded
- **Area / components under test:** ci-replay (other test)
- **Machine:** cloud container

## What was tested and why

The checks of the job in .github/workflows/ci-cd.yml that read documents, scripts and Compose files, on the merge with main of 26 December.

## How it was run

The commands of the job, run one after the other with Python in isolated mode.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 250, failed 0, skipped 1 (tests); exit code 0; duration 14.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `12ac6dfef992` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141638Z_ci-replay_12ac6df`
