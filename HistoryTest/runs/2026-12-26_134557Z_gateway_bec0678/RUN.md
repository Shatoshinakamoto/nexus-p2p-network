# 2026-12-26_134557Z_gateway_bec0678 — Gateway: full Go suite with the race detector (shard checks, tool executor, home-less embeddings)

- **Date (UTC) / duration:** 2026-12-26T13:45:57Z / 301.6 s
- **Requested by / task or thread:** finish-distributed-runtime-rows
- **Commit / branch / PR:** bec06785ce6f7147600491f4a11ee993aa1c4d7b / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

All gateway tests, new ones included: shard_checks_test.go (PRC-F-37), tool_executor_test.go and toolexec_test.go (R-023), shared_embed_test.go (PRC-E-03).

## How it was run

go test -race ./... with Go 1.27.5 in P2P-AI-Gateways/Go

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 2, skipped 0 (tests); exit code 1; duration 301.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

cd P2P-AI-Gateways/Go && GOTOOLCHAIN=go1.27.5 go test -race ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_134557Z_gateway_bec0678`
