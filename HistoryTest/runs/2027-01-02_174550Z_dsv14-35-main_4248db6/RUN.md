# 2027-01-02_174550Z_dsv14-35-main_4248db6 — Own domains and canvas PNG on the newest main

- **Date (UTC) / duration:** 2027-01-02T17:45:50Z / 365.9 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 4248db644b1f7c30a43e9f4505081322be4f204a / claude/project-thread-teq3go
- **Area / components under test:** dsv14-35-main (unit test)
- **Machine:** cloud container

## What was tested and why

Go node packages, desktop app type check, unit tests, build and UI smoke, desktop core tests, app crate check, formatting, API docs check

## How it was run

go vet/test; npm test, npm run build, ui-smoke; cargo test and cargo check; check_api_docs.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 171, failed 0, skipped 10 (packages); exit code 0; duration 365.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4248db644b1f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_174550Z_dsv14-35-main_4248db6`
