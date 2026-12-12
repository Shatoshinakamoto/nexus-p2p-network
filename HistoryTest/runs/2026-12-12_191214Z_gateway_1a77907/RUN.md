# 2026-12-12_191214Z_gateway_1a77907 — admin_replicas_e2e.py with one shared node key per deployment

- **Date (UTC) / duration:** 2026-12-12T19:12:14Z / 17.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1a77907e4127537742e08ae6e26620749ed8a2d3 / not recorded
- **Area / components under test:** gateway (e2e test)
- **Machine:** cloud container

## What was tested and why

two Go gateway replicas on a real local redis-server: shared admin audit/usage/jobs, Redis down/back, history file restart, admin allow-list; the script now gives Redis-backed replicas one node key (the PC run exited 2 with one key each)

## How it was run

python3 -I scripts/admin_replicas_e2e.py (redis-server, loopback only)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 17.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/admin_replicas_e2e.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_191214Z_gateway_1a77907`
