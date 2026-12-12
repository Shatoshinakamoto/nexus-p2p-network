# 2026-12-12_133349Z_gateway_cb9204d — Go gateway module after merging main into replica scaling work

- **Date (UTC) / duration:** 2026-12-12T13:33:49Z / 229.2 s
- **Requested by / task or thread:** thread: Scale P2P-AI gateway sessions and uploads
- **Commit / branch / PR:** cb9204d9e5c4c610c2401d982165ba4b2e786ddd / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Whole Go gateway module plus race run of the shared/relay/upload tests after merging origin/main (contributor accounts, protocol_version in hello).

## How it was run

cd P2P-AI-Gateways/Go; go vet ./... && go test -count=1 ./... && go test -race -count=1 ./internal/uploads ./internal/gateway -run 'Shared|ReplicaRelay|RelayTrace|RelaySharedVRAM|Upload'

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 6 (packages); exit code 0; duration 229.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Same commands from P2P-AI-Gateways/Go with Go 1.27.4.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_133349Z_gateway_cb9204d`
