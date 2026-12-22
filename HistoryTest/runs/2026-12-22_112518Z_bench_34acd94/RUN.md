# 2026-12-22_112518Z_bench_34acd94 — p2pbench swarm-work: claim rules shared with the engine, work loop, command (NBS-36)

- **Date (UTC) / duration:** 2026-12-22T11:25:18Z / 75.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 34acd9435fc16438c51d976b23c0f4262d69d8ee (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

Go tests of the claim records and the winner rule against vectors written by the real nexus-bench (9 claims, 5 ranks, 14 winner cases), the swarm-work loop with a fake runtime and shell runners (winner runs, loser does not, skips, refusals, retry under one claim), and the command's flag handling; whole node Go module with the race detector on the three packages.

## How it was run

go test over the whole node Go module, then -race on sharepkg, internal/benchprov and cmd/p2pbench

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 40, failed 0, skipped 8 (packages); exit code 0; duration 75.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `34acd9435fc1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_112518Z_bench_34acd94`
