# 2026-12-12_185550Z_embodied-hands-smoke_dbce501 — Remote hands real-process smoke: local gateway + p2phands dry run to done, exec run stopped by the dead-man lease

- **Date (UTC) / duration:** 2026-12-12T18:55:50Z / 25.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** dbce501 / not recorded
- **Area / components under test:** embodied-hands-smoke (e2e test)
- **Machine:** cloud container

## What was tested and why

scripts/embodied_hands_smoke.sh: builds gateway and p2phands, starts GATEWAY_EMBODIED_HANDS=on on 127.0.0.1, case 1 dry provider + requester beats -> done, case 2 exec provider (Python executor via line protocol, task skill ref) with heartbeats stopped after 1 s and lease 10 s -> stopped lease_lapsed after 4 steps; plus go test of the gateway TestHands* and node embodiedhands

## How it was run

bash scripts/embodied_hands_smoke.sh on a cloud Linux box; random per-run secrets in a mktemp folder, removed on exit

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 0 (tests); exit code 0; duration 25.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `dbce501` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_185550Z_embodied-hands-smoke_dbce501`
