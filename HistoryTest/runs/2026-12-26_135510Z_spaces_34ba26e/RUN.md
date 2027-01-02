# 2026-12-26_135510Z_spaces_34ba26e — Compose broker and node: unit tests and workspaces on a real engine

- **Date (UTC) / duration:** 2026-12-26T13:55:10Z / 56.5 s
- **Requested by / task or thread:** Build peer sandboxes and tool controls
- **Commit / branch / PR:** 34ba26e042f3a4f65f6c0c82f0f8f91a7258b263 / not recorded
- **Area / components under test:** spaces (integration test)
- **Machine:** cloud container

## What was tested and why

Every test of the broker (with a real Docker engine) and of the node package.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 534, failed 0, skipped 5 (tests); exit code 0; duration 56.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `34ba26e042f3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135510Z_spaces_34ba26e`
