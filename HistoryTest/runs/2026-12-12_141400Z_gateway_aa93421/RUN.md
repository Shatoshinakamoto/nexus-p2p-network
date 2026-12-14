# 2026-12-12_141400Z_gateway_aa93421 — Gateway contributor tests incl. node-port routes

- **Date (UTC) / duration:** 2026-12-12T14:14:00Z / 49.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** aa934210b70cfb4604a1ad4a8169eeee77667429 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

TestContributor* incl. new TestContributorRoutesOnNodePort, TestNodeAttach*

## How it was run

go test -race ./internal/gateway -run TestContributor|TestNodeAttach

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 24, failed 0, skipped 0 (tests); exit code 0; duration 49.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `aa934210b70c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_141400Z_gateway_aa93421`
