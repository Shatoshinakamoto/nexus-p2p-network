# 2026-12-22_042322Z_docs_cbd03e2 — Docs job replay for the A2A desktop and IDE status row

- **Date (UTC) / duration:** 2026-12-22T04:23:22Z / 23.2 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** cbd03e2b34416593f766af8f77995570606f5cfd (plus uncommitted changes) / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

API docs, bundle, licence mirror, profile contract and conformance checks after the design-record row update

## How it was run

bash /tmp/docsjob.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 47, failed 0, skipped 1 (tests); exit code 0; duration 23.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cbd03e2b3441` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_042322Z_docs_cbd03e2`
