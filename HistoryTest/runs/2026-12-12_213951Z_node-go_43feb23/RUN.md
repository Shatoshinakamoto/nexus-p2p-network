# 2026-12-12_213951Z_node-go_43feb23 — reach punch TCP tests (reserved-port retry) + C++ verified-model test syntax check

- **Date (UTC) / duration:** 2026-12-12T21:39:51Z / 68.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 43feb2371739b7f524ae6b4d0ad8426c092b2826 / not recorded
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

tcpAgent retry for Windows reserved TCP ports; [[maybe_unused]] read_path in test_verified_model.cpp

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 68.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `43feb2371739` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_213951Z_node-go_43feb23`
