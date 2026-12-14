# 2026-12-12_204740Z_gateway_ecb0cbf — PC-RS-3 at ecb0cbfe: shared VRAM reservations and relay trace joining across two replicas (mock model server)

- **Date (UTC) / duration:** 2026-12-12T20:47:40Z / not recorded
- **Requested by / task or thread:** PC pass session (relayed by the coordinator)
- **Commit / branch / PR:** ecb0cbfe / not recorded
- **Area / components under test:** gateway (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

GATEWAY_RELAY_SHARED_VRAM and GATEWAY_RELAY_TRACE_JOIN on two replicas with GATEWAY_REPLICA_RELAY, one node declaring 8 GB VRAM, mock model server, Jaeger 2.23.0

## How it was run

owner's Windows PC, run by the PC pass session (its archive: 2026-12-12_203942Z_gateway_ecb0cbf); results relayed to this thread; raw logs stay in that session's archive

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

19/19 pass. Shared VRAM on: two 5 GB models asked at once, one per replica -> one served, the other 503 no_capacity at once; peak 5/8 GB; no reservation left after. Off: both served, peak 10 GB (over-commit, as expected without the switch). Same model on both replicas counts once. Trace join on: relay.serve is a child of node.attempt, no orphan spans, no prompt or API key in any span; off: separate traces. Jaeger 2.23 answers 404 on /api/services: use /api/v3/services and /api/v3/traces. Limits: mock model server and a declared 8 GB size, no model ran and no GPU was opened (accounting proved, not a real card).

passed 19, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-B.md PC-RS-3

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_204740Z_gateway_ecb0cbf`
