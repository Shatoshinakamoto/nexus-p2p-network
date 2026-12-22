# 2026-12-22_140412Z_docs_2f5e46b — Docs checks after the FocusQueue row correction (FQK-1)

- **Date (UTC) / duration:** 2026-12-22T14:04:12Z / 1.8 s
- **Requested by / task or thread:** thread: Bring FocusQueue and Kairos IDE ideas in
- **Commit / branch / PR:** 2f5e46b8114b7dcbddbdc0514c1951e7c8c8e94a (plus uncommitted changes) / not recorded
- **Area / components under test:** docs (other test)
- **Machine:** cloud container

## What was tested and why

The generated wave-2 table no longer lists FocusQueue rows as verified. This run checks the table, the roadmap census and the API docs coverage.

## How it was run

Table assertion in Python, scripts/universal_roadmap_inventory.py --check with its tests, scripts/test_check_api_docs.py, scripts/check_api_docs.py and scripts/test_build_docs_bundle.py, in the cloud checkout with the uncommitted docs change.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 30, failed 0, skipped 0 (tests); exit code 0; duration 1.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2f5e46b8114b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_140412Z_docs_2f5e46b`
