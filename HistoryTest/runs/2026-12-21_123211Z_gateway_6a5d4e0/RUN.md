# 2026-12-21_123211Z_gateway_6a5d4e0 — NSR-33c/d/e on merged main (with NBS-16)

- **Date (UTC) / duration:** 2026-12-21T12:32:11Z / 287.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6a5d4e073a2712273e22d30fdd6934fd68766864 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Full gateway Go module with the race detector after merging origin/main into the NSR-33c/d/e commit

## How it was run

go test -race -count=1 ./... in P2P-AI-Gateways/Go

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 6 (packages); exit code 0; duration 287.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6a5d4e073a27` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_123211Z_gateway_6a5d4e0`
