# 2026-12-22_040309Z_docs_b52a785 — Docs job replay for the A2A-4c status row

- **Date (UTC) / duration:** 2026-12-22T04:03:09Z / 37.7 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** b52a7859f653977e78268f08ee693967161c4897 (plus uncommitted changes) / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

API docs, bundle, licence mirror, profile contract and conformance checks after the design-record row update

## How it was run

bash /tmp/docsjob.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 47, failed 0, skipped 1 (tests); exit code 0; duration 37.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b52a7859f653` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_040309Z_docs_b52a785`
