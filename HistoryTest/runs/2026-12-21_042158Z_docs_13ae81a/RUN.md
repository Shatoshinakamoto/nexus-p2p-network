# 2026-12-21_042158Z_docs_13ae81a — A2A design record status rows: docs checks

- **Date (UTC) / duration:** 2026-12-21T04:21:58Z / 0.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 13ae81a841d69a6251bcd390d4ba38efad5a6122 / not recorded
- **Area / components under test:** docs (unit test)
- **Machine:** cloud container

## What was tested and why

docs-only change to docs/features/a2a-protocol-support.md status table

## How it was run

check_api_docs, build_docs_bundle tests, DCO check

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 2; duration 0.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 2.

## How to reproduce

python3 -I scripts/check_api_docs.py && python3 -I scripts/test_build_docs_bundle.py && python3 -I scripts/check_dco.py origin/main..HEAD

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_042158Z_docs_13ae81a`
