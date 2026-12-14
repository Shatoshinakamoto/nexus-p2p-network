# 2026-12-12_204307Z_gateway_ecb0cbf — PC pass at ecb0cbfe: rejected POST sizes after the drain fix; PC-RS-1 shared uploads on one host

- **Date (UTC) / duration:** 2026-12-12T20:43:07Z / not recorded
- **Requested by / task or thread:** PC pass session (relayed by the coordinator)
- **Commit / branch / PR:** ecb0cbfe / not recorded
- **Area / components under test:** gateway (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Rejected POSTs at 2 B, 66 KB, 300 KB, 2 MiB, 3.9 MiB and 4.1 MiB (over the 4 MiB cap) on Windows loopback; PC-RS-1: two gateway containers, shared Docker volume, Redis 7.4 over TLS with an ACL user, GATEWAY_UPLOAD_SHARED=on, parts alternating replicas, one replica killed mid-part

## How it was run

owner's Windows PC, run by the PC pass session; results relayed to this thread (zip 12e); raw logs stay in that session's archive

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Rejected POSTs: 0 resets at 2 B, 66 KB, 300 KB, 2 MiB, 3.9 MiB (within the cap: fixed). 4.1 MiB (over the cap, not read by design): 298/300 clients saw a dropped connection. PC-RS-1: 17/17 on ONE host (not two hosts, not NFS/SMB). Finding: after a replica was killed mid-part the other replica accepted parts, but completion answered 409 busy until the 15-minute writer lease expired (completed at 903 s); fixed in af32330e (90 s renewed lease).

passed 17, failed 0, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

PC-RS-1 passed on one host only; the lease finding was fixed after this run and needs a PC re-check; over-cap bodies still reset on Windows (accepted, documented)

## How to reproduce

docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-B.md PC-RS rows

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_204307Z_gateway_ecb0cbf`
