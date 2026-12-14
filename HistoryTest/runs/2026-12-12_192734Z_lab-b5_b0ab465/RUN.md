# 2026-12-12_192734Z_lab-b5_b0ab465 — Lab B5 part 2 after the REA rule-id fix (unit + real WhatWeb/Hadolint/REA)

- **Date (UTC) / duration:** 2026-12-12T19:27:34Z / 13.0 s
- **Requested by / task or thread:** tool-integrations thread, B5 part 2
- **Commit / branch / PR:** b0ab46546fd9d81067b8b996d1fad835b487e553 (plus uncommitted changes) / PR 725
- **Area / components under test:** lab-b5 (unit test)
- **Machine:** cloud container

## What was tested and why

Same suite as 2026-12-12_192358Z_lab-b5_4dcc5c6, re-run after parsers_b5.go stopped dropping REA checks whose id is longer than the catalogue id pattern (they are now reported as rea-unnamed-check). go test -v for internal/lab, internal/labreplica, internal/sandbox and labattest, including TestRealB5ToolsOffline with the real tools.

## How it was run

PATH=/usr/bin:/bin:/usr/local/go/bin:/opt/node22/bin:<dir with hadolint v2.16.1 linux-x86_64 binary and rea from npm ci of deploy/lab/rea>. System whatweb (Debian 0.5.5) needs the system Ruby first on PATH. Node 22.23.5. Go 1.27.4.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 92, failed 0, skipped 5 (tests); exit code 0; duration 13.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -count=1 -v ./internal/lab/ ./internal/labreplica/ ./internal/sandbox/ ./labattest/  (put whatweb, hadolint and rea on PATH to run TestRealB5ToolsOffline)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_192734Z_lab-b5_b0ab465`
