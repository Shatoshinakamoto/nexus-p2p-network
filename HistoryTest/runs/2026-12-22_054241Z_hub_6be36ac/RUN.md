# 2026-12-22_054241Z_hub_6be36ac — CSH-18 reader: hub revocation list (gateway hub tests)

- **Date (UTC) / duration:** 2026-12-22T05:42:41Z / 25.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6be36ac5dad1268c34296ac982cbe67e975713c3 / not recorded
- **Area / components under test:** hub (unit test)
- **Machine:** cloud container

## What was tested and why

hub_revocations_test.go (master vector, apply/refuse/newer-only/publisher revoke/stored list/tamper, config) plus all community hub tests

## How it was run

go test -race on internal/gateway, hub tests; full go test -race ./... passed before the commit (exit 0)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 42, failed 0, skipped 0 (tests); exit code 0; duration 25.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go test -race -count=1 -run 'HubRevocations|TestHub' ./internal/gateway

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_054241Z_hub_6be36ac`
