# 2026-12-12_222929Z_gateway_089816a — PC-RS-1 mid-part kill rerun at 089816ac: short renewed writer lease

- **Date (UTC) / duration:** 2026-12-12T22:29:29Z / not recorded
- **Requested by / task or thread:** PC pass session (relayed by the coordinator)
- **Commit / branch / PR:** 089816ac / not recorded
- **Area / components under test:** gateway (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Two gateway containers, shared Docker volume, Redis over TLS, GATEWAY_UPLOAD_SHARED=on; one replica killed mid-part, completion on the other

## How it was run

owner's Windows PC, run by the PC pass session; results relayed to this thread; raw logs stay in that session's archive

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

17/17 pass. Completion on the surviving replica succeeded 89 s after the kill (was 903 s at ecb0cbfe). One host only. Lease renewal during a long-streaming part not exercised (1 MiB parts finish fast); covered by the unit test and folded into PC-RS-1a.

passed 17, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

docs/roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-B.md PC-RS-1 / PC-RS-1a

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_222929Z_gateway_089816a`
