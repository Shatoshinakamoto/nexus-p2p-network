# 2026-12-21_101351Z_docs_4486acd — Docs job replay for A2A-4b

- **Date (UTC) / duration:** 2026-12-21T10:13:51Z / 9.3 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 4486acdc4479fc300795425134d86cdaca9875bf / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

API docs coverage, bundle, licence mirror, profile contract and conformance checks after A2A-4b docs

## How it was run

bash /tmp/docsjob.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 47, failed 0, skipped 1 (tests); exit code 0; duration 9.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4486acdc4479` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_101351Z_docs_4486acd`
