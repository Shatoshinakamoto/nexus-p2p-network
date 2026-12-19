# 2026-12-19_202055Z_embodied-nxdb58-40-gateway_54f5eea — NXDB-58.40 on PR #746: NXDB packs (v1 + hybrid) in the Go reader and gateway; full gateway module, race

- **Date (UTC) / duration:** 2026-12-19T20:20:55Z / 282.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 54f5eeab2f1b66ecc67871b9d9198b1dc6740c21 (plus uncommitted changes) / not recorded
- **Area / components under test:** embodied-nxdb58-40-gateway (integration test)
- **Machine:** cloud container

## What was tested and why

Branch nxdb58-40 on top of PR #746 (hybrid reader): NXDB vectors verify in embodiedpack, gateway commons serves them, federation relays hybrid heads with their post-quantum fields; whole module as regression.

## How it was run

go test -race ./... with Go 1.27.4.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped 6 (packages); exit code 0; duration 282.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go test -race ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_202055Z_embodied-nxdb58-40-gateway_54f5eea`
