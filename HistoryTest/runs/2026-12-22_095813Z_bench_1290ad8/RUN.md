# 2026-12-22_095813Z_bench_1290ad8 — Benchmark swarm relay against a real nexus-runtime (NBS-35, NBS-36 first part)

- **Date (UTC) / duration:** 2026-12-22T09:58:13Z / 5.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1290ad82594235364386e7d21bd483f9223ea03a (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

NBS-35/36: gateway relay code and p2pbench swarm-publish against a real nexus-runtime with share_bench on: records go both ways, verified, own record not stored twice

## How it was run

scripts/real/nbs_swarm_relay_e2e.sh as root with the p2pbench step as an unprivileged user; runtime = nexus-engine main 39e680d9a debug build

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 5.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1290ad825942` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_095813Z_bench_1290ad8`
