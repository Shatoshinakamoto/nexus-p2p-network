# 2026-12-21_125032Z_gateway_d2f63db — Gateway race suite with X-P2P-Budget session cap (NSR-30)

- **Date (UTC) / duration:** 2026-12-21T12:50:32Z / 312.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d2f63dba5dfd623306c92b823c787f2aefc90ee7 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Full gateway Go test suite with the race detector after adding the X-P2P-Budget per-request cap to prepaid session draws (pay_session.go payBudgetMax). TestPaySessionFlow covers over-cap, free, malformed and within-cap headers.

## How it was run

go test -race -count=1 ./... in P2P-AI-Gateways/Go, Go 1.27.5 via GOTOOLCHAIN=auto

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 6 (packages); exit code 0; duration 312.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && GOTOOLCHAIN=auto go test -race -count=1 ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_125032Z_gateway_d2f63db`
