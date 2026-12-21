# 2026-12-21_043509Z_docs_ffdadd6 — A2A-4a directory: scripts/docs job replay + gateway conformance

- **Date (UTC) / duration:** 2026-12-21T04:35:09Z / 8.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ffdadd6aba713209dbcc99b2e9a3b7fe5078861b / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

docs and script checks after A2A-4a (API doc coverage, docs bundle, licence mirror, profile contract, conformance)

## How it was run

/tmp/docsjob.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 47, failed 0, skipped 1 (tests); exit code 0; duration 8.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash /tmp/docsjob.sh (steps listed in command output)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_043509Z_docs_ffdadd6`
