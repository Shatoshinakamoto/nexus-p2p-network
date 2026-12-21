# 2026-12-21_073936Z_gateway_7989aff — Measured diagnostics benchmark (P09 truth fix)

- **Date (UTC) / duration:** 2026-12-21T07:39:36Z / 0.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7989aff9e / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

diag_benchmark.go real measured bandwidth/RAM spec replacing the 800 GB/s fabricated sample peer; honesty flags; predictFromMeasured GPU-less handling

## How it was run

GOTOOLCHAIN=go1.27.5 GOFLAGS=-mod=mod go test -race ./internal/gateway/ (focused diag_benchmark tests here; full package suite run separately, 237s ok)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0; exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && GOTOOLCHAIN=go1.27.5 GOFLAGS=-mod=mod go test -race ./internal/gateway/ -run 'TestMeasureMemBandwidth|TestReadLinuxMemTotal|TestMeasureLocalPeerSpec|TestLocalMeasuredPeerSpec|TestPredictFromMeasured'

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_073936Z_gateway_7989aff`
