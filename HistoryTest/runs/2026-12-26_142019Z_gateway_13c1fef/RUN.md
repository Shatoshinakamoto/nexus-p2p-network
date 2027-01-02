# 2026-12-26_142019Z_gateway_13c1fef — Audit plans: whole gateway suite with the race detector after merging main

- **Date (UTC) / duration:** 2026-12-26T14:20:19Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 13c1fef21d54341968a38b5ef79e4a9ed266b430 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

The merged state: audit plans and the gateway fixes of 26 December.

## How it was run

go vet ./... and go test -race ./... in P2P-AI-Gateways/Go, Go 1.27.5.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All packages with tests pass.

passed 28, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `13c1fef21d54` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gw3.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142019Z_gateway_13c1fef`
