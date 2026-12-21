# 2026-12-20_223647Z_node-go_d645274 — NR-8 native VRAM sizing + Windows registry VRAM: Go node tests

- **Date (UTC) / duration:** 2026-12-20T22:36:47Z / 72.2 s
- **Requested by / task or thread:** thread: audit-and-finish-roadmaps (NR-7/NR-8 cloud fixes)
- **Commit / branch / PR:** d6452742c551acf4f214d6165e75b251f95b1d4e / claude/net-nr7-nr8-dual-engine-1797806124
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Verify the node reports the real container size as vram_bytes (not a flat 4 GB fallback) and that the Windows WMI fallback prefers the 64-bit registry qwMemorySize over the 4 GiB-capped AdapterRAM, bounded.

## How it was run

env GOTOOLCHAIN=go1.27.5 (the CI toolchain) GOFLAGS=-mod=mod go test -race ./internal/node/ in P2P-AI-Nodes/Go.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 72.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d6452742c551` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_223647Z_node-go_d645274`
