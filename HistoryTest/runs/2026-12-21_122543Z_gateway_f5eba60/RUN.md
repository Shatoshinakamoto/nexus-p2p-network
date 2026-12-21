# 2026-12-21_122543Z_gateway_f5eba60 — NSR-33c/d/e: payouts paid, prepaid sessions, co-signing across replicas

- **Date (UTC) / duration:** 2026-12-21T12:25:43Z / 290.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f5eba60eed6e0ed9a81b658811f8af6fd4a81eb4 (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Full gateway Go module with the race detector after adding pay_paid.go, pay_session.go and replica co-signing (working tree on top of the commit shown)

## How it was run

go test -race -count=1 ./... in P2P-AI-Gateways/Go

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 6 (packages); exit code 0; duration 290.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f5eba60eed6e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_122543Z_gateway_f5eba60`
