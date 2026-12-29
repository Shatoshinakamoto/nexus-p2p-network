# 2026-12-26_205858Z_fleet_709f06d — Shared folders keep away from what the machine runs: changed packages, three systems, bundle, DCO, secrets, SAST gate

- **Date (UTC) / duration:** 2026-12-26T20:58:58Z / 763.8 s
- **Requested by / task or thread:** Sheprd concepts thread (cloud)
- **Commit / branch / PR:** 709f06d9f191d65a6944484a8a4b141932972564 / not recorded
- **Area / components under test:** fleet (integration test)
- **Machine:** cloud container

## What was tested and why

The host server refuses folders that hold the files of a CI runner or programs of this machine. Tests with an attacking device, links, parent folders and a runner that starts later.

## How it was run

artifacts/quick.sh; Go 1.27.5 with the race detector; Windows and macOS vetted only; gosec v2.31.0, bandit, semgrep and scripts/sast_gate.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (packages); exit code 0; duration 763.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `709f06d9f191` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/quick.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_205858Z_fleet_709f06d`
