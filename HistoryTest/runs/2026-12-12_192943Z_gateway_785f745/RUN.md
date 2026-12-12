# 2026-12-12_192943Z_gateway_785f745 — PC pass at 785f7454: rejected POSTs, relayed credits, shared-credit spend, replica e2e, PC-RS-2

- **Date (UTC) / duration:** 2026-12-12T19:29:43Z / not recorded
- **Requested by / task or thread:** PC pass session (relayed by the coordinator)
- **Commit / branch / PR:** 785f7454b / not recorded
- **Area / components under test:** gateway (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Windows loopback rejected POSTs by body size; relayed credits; shared-credit spend across replicas (at 72e270e4c); admin_replicas_e2e.py unmodified; PC-RS-2 round-robin node sessions with the holder killed

## How it was run

owner's Windows PC, run by the PC pass session; results relayed to this thread; raw logs stay in that session's archive

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Rejected POSTs: partial (<=60 KB 0/1500 resets; ~64 KB 25/900, 66 KB 8/300, 300 KB 63/300 lost) -> fixed in d0a64ea (drain up to the body cap). Relayed credits: pass 6/6 (3668 tokens used = booked). Shared-credit spend: pass (917 matured credits spent once, then 429 on both replicas; overshoot 203 tokens from 2 in-flight requests; one unreproduced 503 no_capacity). admin_replicas_e2e.py: 23 passed, 0 failed, 1 skipped. PC-RS-2: partial 8/10 (node calls split 1038/1037, one sign-in; after killing the holder re-attach ~25 s, chats resumed ~35 s vs the row's 10 s; failover mode ~12 s).

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

No reason recorded.

## How to reproduce

docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-B.md PC-RS rows

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_192943Z_gateway_785f745`
