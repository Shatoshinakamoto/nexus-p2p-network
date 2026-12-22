# 2026-12-22_071812Z_gateway_ee0d000 — Shared benchmark queue across replicas over Redis (NBS-15)

- **Date (UTC) / duration:** 2026-12-22T07:18:12Z / 58.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ee0d000e93267ea408571259633fc9847b15b64c (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

bench_shared.go: one signed queue log in Redis (lock + append-if-LLEN script), every replica verifies and applies others' lines, mirrors them to its file; heartbeats, records and adverts shared; forged line -> 503; seeding from a local file; key file required. Plus every bench, compaction and credits test

## How it was run

go test -race on the gateway package, miniredis and a local real redis-server 127.0.0.1:6391 (P2P_TEST_REDIS_URL)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 34, failed 0, skipped 0 (tests); exit code 0; duration 58.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ee0d000e9326` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_071812Z_gateway_ee0d000`
