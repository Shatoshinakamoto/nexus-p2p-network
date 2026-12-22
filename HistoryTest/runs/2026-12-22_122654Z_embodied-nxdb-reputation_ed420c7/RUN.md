# 2026-12-22_122654Z_embodied-nxdb-reputation_ed420c7 — ENW-27: gateway reputation replayed against NXDB's shared vector; receipt taken at the report

- **Date (UTC) / duration:** 2026-12-22T12:26:54Z / 205.8 s
- **Requested by / task or thread:** embodied network thread (ENW-27)
- **Commit / branch / PR:** ed420c73f874806df07b2705a0af686e724ab78d / not recorded
- **Area / components under test:** embodied-nxdb-reputation (integration test)
- **Machine:** cloud container

## What was tested and why

ENW-27. The gateway's remote-hands reputation must give the same answers as NXDB's reputation book. TestNXDBReputationVector replays the 21 steps of the shared vector (nexus-database ad12797) through the gateway's own routes. The run also covers the rule change that the comparison caused (a done report with a receipt digest that already counts for another task is refused with 409 receipt_reused), the provider helper closing such a task as stopped, and a late proof for an outcome that left the bounded book.

## How it was run

Whole gateway package without the race detector (as in earlier runs of this thread), then the node packages embodiedhands, embodiedpack and cmd/p2phands with the race detector. Go standard library only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (packages); exit code 0; duration 205.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

(cd P2P-AI-Gateways/Go && go test -count=1 ./internal/gateway) && (cd P2P-AI-Nodes/Go && go test -race -count=1 ./embodiedhands ./embodiedpack ./cmd/p2phands)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_122654Z_embodied-nxdb-reputation_ed420c7`
