# 2026-12-26_164502Z_release-workflow_9b3d917 — Rules of the release workflow, with the installer list

- **Date (UTC) / duration:** 2026-12-26T16:45:02Z / 0.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9b3d9179eb66ce3de269961741891b3471898098 / not recorded
- **Area / components under test:** release-workflow (other test)
- **Machine:** cloud container

## What was tested and why

release.yml stops when setup-bundle.list lags behind the sources

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/test_release_workflow.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_164502Z_release-workflow_9b3d917`
