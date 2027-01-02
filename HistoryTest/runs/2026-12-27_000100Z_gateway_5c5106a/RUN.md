# 2026-12-27_000100Z_gateway_5c5106a — Shared API cases: whole suite and every case picked alone

- **Date (UTC) / duration:** 2026-12-27T00:01:00Z / 627.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5c5106a73bbdb8d53b415b3155993da1a9c15d0b (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

needs field of the shared API cases: checker tests, 129 cases on go and dts, and each of 111 case ids alone on go.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 627.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5c5106a73bbd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_000100Z_gateway_5c5106a`
