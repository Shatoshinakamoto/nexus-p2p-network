# 2026-12-12_131119Z_gateway_9bfb8b0 — PC: go test, Go gateway, after PR 723

- **Date (UTC) / duration:** 2026-12-12T13:11:19Z / 257.8 s
- **Requested by / task or thread:** claude-thread
- **Commit / branch / PR:** 9bfb8b08a96c7288e853f2628df7950f99a22238 / claude/project-thread-3srx2a
- **Area / components under test:** gateway (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Full Go gateway suite on Windows at main after the plan journal is closed in TestPlacementFiltersByTrust

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 1; duration 257.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `9bfb8b08a96c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_131119Z_gateway_9bfb8b0`
