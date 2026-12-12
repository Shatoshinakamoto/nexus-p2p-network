# 2026-12-12_192358Z_lab-b5_4dcc5c6 — Lab B5 part 2: approvals, HAR passive checks, replica target, WhatWeb/REA/Hadolint (unit + real tools)

- **Date (UTC) / duration:** 2026-12-12T19:23:58Z / 13.2 s
- **Requested by / task or thread:** tool-integrations thread, B5 part 2
- **Commit / branch / PR:** 4dcc5c6cc7473a84793c1e0147f6eb7fbe6cf75e / PR 725
- **Area / components under test:** lab-b5 (unit test)
- **Machine:** cloud container

## What was tested and why

go test -v for internal/lab, internal/labreplica, internal/sandbox and labattest at the B5 part 2 commit. Covers: passive web checks on a crafted HAR (expected rules, no recorded value or third-party origin in any finding), grouped examples, cookie parsing, the WhatWeb/REA/Hadolint parsers on real tool output and on hostile input, approval list parsing, selection gates (dynamic needs the replica AND a per-run approval; an approval opens only its own tool; planned tools never run), catalogue rules ({url} only for dynamic tools, no invented built-ins), the replica on loopback and its shutdown, an end-to-end p2plab scan of a HAR target with an approved fake WhatWeb that fetches the replica, runner approval parsing + attestation signing, and real WhatWeb 0.5.5, Hadolint v2.16.1 and REA 7.1.0 runs (TestRealB5ToolsOffline).

## How it was run

PATH=/usr/bin:/bin:/usr/local/go/bin:/opt/node22/bin:<dir with hadolint v2.16.1 linux-x86_64 binary (sha256 a61d39d9...) and rea from npm ci of deploy/lab/rea>. System whatweb (Debian 0.5.5) needs the system Ruby first on PATH. Node 22.23.5. Go 1.27.4.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 92, failed 0, skipped 5 (tests); exit code 0; duration 13.2 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_192358Z_lab-b5_4dcc5c6`
