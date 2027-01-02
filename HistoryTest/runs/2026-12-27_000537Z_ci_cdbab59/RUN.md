# 2026-12-27_000537Z_ci_cdbab59 — Workflow replay: teleport batch with the hang repair

- **Date (UTC) / duration:** 2026-12-27T00:05:37Z / 1579.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** cdbab590a5f2bfcf602f59b2c2be4c858672a1bb (plus uncommitted changes) / not recorded
- **Area / components under test:** ci (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 76, failed 0, skipped 14 (packages); exit code 0; duration 1579.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cdbab590a5f2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_000537Z_ci_cdbab59`
