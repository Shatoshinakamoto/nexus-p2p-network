# 2026-12-12_132714Z_gateway_3ec0670 — Gateway replicas: shared uploads, shared node sessions, shared attached VRAM, relayed trace join (race)

- **Date (UTC) / duration:** 2026-12-12T13:27:14Z / 28.1 s
- **Requested by / task or thread:** thread: Scale P2P-AI gateway sessions and uploads
- **Commit / branch / PR:** 3ec0670f9b0e2de886e82e97c5d329383521cca1 / not recorded
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

Two-replica tests (miniredis, shared temp volume) for PRC-A-02/B-09 shared upload storage, PRC-A-06/B-01 shared node sessions with forwarding, PRC-B-16 shared VRAM for attached nodes, PRC-B-41 relayed trace join, plus the existing relay and upload tests, under the race detector.

## How it was run

cd P2P-AI-Gateways/Go; go test -race -v -count=1 ./internal/uploads ./internal/gateway -run 'Shared|ReplicaRelay|RelayTrace|RelaySharedVRAM|Upload'

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 81, failed 0, skipped 3 (tests); exit code 0; duration 28.1 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_132714Z_gateway_3ec0670`
