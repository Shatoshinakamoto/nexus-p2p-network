# 2026-12-12_130812Z_gateway_993c35e — Gateway Go suite after plan journal close fix

- **Date (UTC) / duration:** 2026-12-12T13:08:12Z / 143.9 s
- **Requested by / task or thread:** claude-thread
- **Commit / branch / PR:** 993c35ea78e5d7330eaf6c597de378dcbf5c7d39 / claude/project-thread-3srx2a
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

go test ./... -count=1 after closing the plan journal in TestPlacementFiltersByTrust

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 4 (packages); exit code 0; duration 143.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `993c35ea78e5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_130812Z_gateway_993c35e`
