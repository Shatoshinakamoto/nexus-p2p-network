# 2026-12-22_143422Z_enw29-gap-board-sim_90c3874 — ENW-29 gap board simulation, three settings

- **Date (UTC) / duration:** 2026-12-22T14:34:22Z / 44.9 s
- **Requested by / task or thread:** embodied network thread (ENW-29)
- **Commit / branch / PR:** 90c3874cd1e29693aa5983bcbf59f8143e3c47d4 / not recorded
- **Area / components under test:** enw29-gap-board-sim (eval test)
- **Machine:** cloud container

## What was tested and why

Whether a gap board is worth building and which design: four gateways (today, tags, board on pack votes, board on intent reports) under the same simulated demand. A simulation with stated assumptions, not a measurement of a real network.

## How it was run

scripts/research/enw29_gap_board_sim.py with its default seeds (10) and 90 days, the three settings of the research page side by side. Standard library only, no model, no network.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 44.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/research/enw29_gap_board_sim.py; python3 -I scripts/research/enw29_gap_board_sim.py --nodes 60 --explorers 3; python3 -I scripts/research/enw29_gap_board_sim.py --good 0.4

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_143422Z_enw29-gap-board-sim_90c3874`
