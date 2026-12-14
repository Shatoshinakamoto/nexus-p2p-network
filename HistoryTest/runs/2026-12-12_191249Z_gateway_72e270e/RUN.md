# 2026-12-12_191249Z_gateway_72e270e — PC-RS-4: replica crash mid-chat with GATEWAY_NODE_SESSIONS=failover (owner's PC)

- **Date (UTC) / duration:** 2026-12-12T19:12:49Z / not recorded
- **Requested by / task or thread:** PC pass session (relayed by the coordinator)
- **Commit / branch / PR:** 72e270e4c / not recorded
- **Area / components under test:** gateway (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

two gateway replicas with failover on real Redis, one real node; the node's replica killed mid-answer, streamed and non-streamed

## How it was run

run on the owner's Windows PC by the PC pass session; results relayed to this thread; raw logs stay in that session's archive

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

15/15 pass: the surviving replica finished the full, identical answer in about 12 s, streamed and non-streamed, with no new node sign-in. Same PC session: two replicas on real Redis 23 passed / 0 failed / 1 skipped, 11 Go RealRedis tests passed. Found: relayed-request credit loss (fixed in 202a0407), admin_replicas_e2e.py exit 2 with one key per gateway (fixed in 1a77907), 23/1200 rejected POSTs reset on Windows loopback (fixed in 1a77907).

passed 15, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-B.md PC-RS-4 steps

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_191249Z_gateway_72e270e`
