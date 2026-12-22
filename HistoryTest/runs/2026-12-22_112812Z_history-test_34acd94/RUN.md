# 2026-12-22_112812Z_history-test_34acd94 — Recorder: key-like redaction and gitleaks gate before a run is recorded

- **Date (UTC) / duration:** 2026-12-22T11:28:12Z / 16.3 s
- **Requested by / task or thread:** roadmap-audit thread (coordinator relay)
- **Commit / branch / PR:** 34acd9435fc16438c51d976b23c0f4262d69d8ee (plus uncommitted changes) / not recorded
- **Area / components under test:** history-test (unit test)
- **Machine:** cloud container

## What was tested and why

The recorder's own tests after adding key-like value redaction and the pre-record gitleaks gate (24 tests), with gitleaks on PATH.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 24, failed 0, skipped 0 (tests); exit code 0; duration 16.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `34acd9435fc1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_112812Z_history-test_34acd94`
