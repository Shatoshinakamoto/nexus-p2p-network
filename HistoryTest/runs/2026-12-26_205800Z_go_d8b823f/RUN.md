# 2026-12-26_205800Z_go_d8b823f — The state file of p2pai train on Windows

- **Date (UTC) / duration:** 2026-12-26T20:58:00Z / not recorded
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** d8b823f98abbefe332bd3f304ef9174a60ac9792 / not recorded
- **Area / components under test:** go (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether p2pai train can replace its state file on Windows after the repair.

## How it was run

Two tests of P2P-AI-Clients/Go/cmd/p2pai, 40 times each.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

80 of 80 passed. Without the repair the first test failed 12 of 40 times on the same machine.

passed 80, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `d8b823f98abb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/p2pai-win.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_205800Z_go_d8b823f`
