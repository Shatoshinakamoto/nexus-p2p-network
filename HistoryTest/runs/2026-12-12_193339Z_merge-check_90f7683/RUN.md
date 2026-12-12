# 2026-12-12_193339Z_merge-check_90f7683 — PR 725 after merging main f223af3b: gateway package + nodes lab/sandbox/labattest

- **Date (UTC) / duration:** 2026-12-12T19:33:39Z / 182.9 s
- **Requested by / task or thread:** tool-integrations thread, B5 part 2
- **Commit / branch / PR:** 90f76833dc7b278cec64427ad35fa0a80a8f0e5d / PR 725
- **Area / components under test:** merge-check (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check after merging main (f223af3b: credits for relayed jobs, body drain, embodied network) into the B5 part 2 branch: the whole gateway package (credits.go and server.go auto-merged) and the nodes lab, labreplica, sandbox and labattest packages with the real WhatWeb, Hadolint and REA on PATH.

## How it was run

Go 1.27.4, Node 22.23.5, cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1731, failed 0, skipped 19 (tests); exit code 0; duration 182.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go test -count=1 ./internal/gateway/; cd ../../P2P-AI-Nodes/Go && go test -count=1 -v ./internal/lab/ ./internal/labreplica/ ./internal/sandbox/ ./labattest/

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_193339Z_merge-check_90f7683`
