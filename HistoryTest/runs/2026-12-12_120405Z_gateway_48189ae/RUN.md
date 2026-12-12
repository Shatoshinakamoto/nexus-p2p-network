# 2026-12-12_120405Z_gateway_48189ae — Embodied network: gateway full suite + node embodied packages

- **Date (UTC) / duration:** 2026-12-12T12:04:05Z / 161.0 s
- **Requested by / task or thread:** thread Build embodied AI network in P2P-AI
- **Commit / branch / PR:** 48189ae7139a783291fc42badaa05377579d36c7 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Full gateway Go test suite (regression check after adding embodied_commons.go and config/server wiring) plus the three new node packages embodiedpack, embodiedscope, receiptlog (cross-language vectors from Rust nexus-embodb and the TS receipt log).

## How it was run

go test -count=1 ./internal/gateway/ in P2P-AI-Gateways/Go, then go test ./embodiedpack/ ./embodiedscope/ ./receiptlog/ in P2P-AI-Nodes/Go; Go 1.27.4, linux/amd64 cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0 (tests); exit code 0; duration 161.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash -c 'cd P2P-AI-Gateways/Go && go test -count=1 ./internal/gateway/ && cd ../../P2P-AI-Nodes/Go && go test -count=1 ./embodiedpack/ ./embodiedscope/ ./receiptlog/'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_120405Z_gateway_48189ae`
