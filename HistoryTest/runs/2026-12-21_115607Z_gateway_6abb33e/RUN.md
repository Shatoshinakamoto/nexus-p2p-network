# 2026-12-21_115607Z_gateway_6abb33e — NBS-16 scheduler: gateway + provider Go tests with -race

- **Date (UTC) / duration:** 2026-12-21T11:56:07Z / 340.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6abb33e5ebf140e342f15c86f9ed7599758b3946 (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Gateway internal/gateway (all packages) and P2P-AI-Nodes Go (all packages) with -race after NBS-16 random assignment, signed adverts, automatic Quick jobs and p2pbench adverts

## How it was run

go test -race ./... in both Go modules

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 1; duration 340.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `6abb33e5ebf1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_115607Z_gateway_6abb33e`
