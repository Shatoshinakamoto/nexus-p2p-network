# 2026-12-12_132751Z_gateway_3ec0670 — Go gateway module full test run after the replica-scaling switches

- **Date (UTC) / duration:** 2026-12-12T13:27:51Z / 146.1 s
- **Requested by / task or thread:** thread: Scale P2P-AI gateway sessions and uploads
- **Commit / branch / PR:** 3ec0670f9b0e2de886e82e97c5d329383521cca1 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Whole P2P-AI-Gateways/Go module (all packages) after adding GATEWAY_UPLOAD_SHARED, GATEWAY_NODE_SESSIONS, GATEWAY_RELAY_SHARED_VRAM and GATEWAY_RELAY_TRACE_JOIN, to show the default (switches off) behaviour is unchanged.

## How it was run

cd P2P-AI-Gateways/Go; go vet ./... && go test -count=1 ./...

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 5 (packages); exit code 0; duration 146.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Same command from P2P-AI-Gateways/Go with Go 1.27.4.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_132751Z_gateway_3ec0670`
