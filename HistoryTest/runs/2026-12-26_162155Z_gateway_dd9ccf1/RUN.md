# 2026-12-26_162155Z_gateway_dd9ccf1 — All gateway tests with the sign-in route

- **Date (UTC) / duration:** 2026-12-26T16:21:55Z / 58.7 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** dd9ccf15e8b7e99674b4eadd6588a17c2ae5583d / claude/network-9router-sign-in-1798300428
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

GET /v1/sign-in and the account client 9router (NSR-8), with every other test of the gateway package

## How it was run

scripts/go_test_parts.py, four parts

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 58.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `dd9ccf15e8b7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_162155Z_gateway_dd9ccf1`
