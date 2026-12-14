# 2026-12-13_112654Z_docs_d2eddff — API docs coverage check + its unit tests + docs bundle check

- **Date (UTC) / duration:** 2026-12-13T11:26:54Z / 1.4 s
- **Requested by / task or thread:** Document 34 undocumented API routes
- **Commit / branch / PR:** d2eddffd282cbe4f7a19e21a18c7bced6587bf85 / not recorded
- **Area / components under test:** docs (scan test)
- **Machine:** cloud container

## What was tested and why

check_api_docs on main reported 34 undocumented routes; this run checks the new docs/api rows cover every route the scanner finds, and the bundle is current.

## How it was run

bash -c: check_api_docs.py; python3 -m unittest scripts/test_check_api_docs.py; build_docs_bundle.py --check

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 15, failed 0, skipped 0 (tests); exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d2eddffd282c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_112654Z_docs_d2eddff`
