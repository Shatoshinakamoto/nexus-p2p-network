# 2026-12-26_160102Z_spaces_4726138 — Workspaces on a real engine under gVisor

- **Date (UTC) / duration:** 2026-12-26T16:01:02Z / 94.6 s
- **Requested by / task or thread:** Build peer sandboxes and tool controls
- **Commit / branch / PR:** 4726138ceb4b7866c93bdc245e9a03af921ffb0f / 822
- **Area / components under test:** spaces (integration test)
- **Machine:** cloud container

## What was tested and why

P2P_COMPOSE_IT_ISOLATION=gvisor: every engine test of workspaces under gVisor (runsc release-20261226.0, --overlay2=none), among them memory and process exhaustion and coming back with the files.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0 (tests); exit code 0; duration 94.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4726138ceb4b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_160102Z_spaces_4726138`
