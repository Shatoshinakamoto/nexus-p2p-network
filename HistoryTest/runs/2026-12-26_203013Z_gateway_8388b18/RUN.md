# 2026-12-26_203013Z_gateway_8388b18 — Gateway tests with the long text mode

- **Date (UTC) / duration:** 2026-12-26T20:30:13Z / not recorded
- **Requested by / task or thread:** roadmap-audit
- **Commit / branch / PR:** 8388b18feae69c8c7f58c6a0fc503b4e0e80fbe7 / claude/network-files-test-windows-1798315852
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Chat over a text longer than one context window (long_text.go) and the whole gateway module.

## How it was run

go vet and go test ./... -count=1 -v in P2P-AI-Gateways/Go; the log keeps the results, not the request lines. The long text tests also passed with -race. Peers are stand-ins, no real model.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All packages passed.

passed 2219, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

cd P2P-AI-Gateways/Go && go test ./internal/gateway -race -run LongText

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gw2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_203013Z_gateway_8388b18`
