# 2026-12-22_143842Z_web_a80eedd — Web app after raising Vite to 8.3.8 and the other build tools: install, lint, types, unit tests, build

- **Date (UTC) / duration:** 2026-12-22T14:38:42Z / 50.1 s
- **Requested by / task or thread:** Audit and finish all roadmaps: Vite security update
- **Commit / branch / PR:** a80eedd107b5a5d0560981c377f0895fa3f32fca / claude/net-vite-kev-1797949687
- **Area / components under test:** web (build test)
- **Machine:** cloud container

## What was tested and why

The web app's lock file held Vite 8.3.5 (GHSA-p4f5-76q4-ffq7, exploited). This run checks that the app still installs, passes its checks and builds with Vite 8.3.8, cross-spawn 7.1.2, semver 6.3.2 and 7.8.6 and typescript-eslint 8.74.0.

## How it was run

projects/input/web_checks.sh from the repository root, Node 22, no install scripts.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 187, failed 0, skipped 0; exit code 0; duration 50.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash projects/input/web_checks.sh from the repository root

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/web_checks.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_143842Z_web_a80eedd`
