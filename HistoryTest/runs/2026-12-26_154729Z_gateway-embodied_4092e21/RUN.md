# 2026-12-26_154729Z_gateway-embodied_4092e21 — NXDB-68: the gap board and NXDB's own server agree, from a vector nexus-database writes

- **Date (UTC) / duration:** 2026-12-26T15:47:29Z / 0.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4092e21159e0bb6d1839acbf60c15ea7fa85ab7c / not recorded
- **Area / components under test:** gateway-embodied (integration test)
- **Machine:** cloud container

## What was tested and why

A node reports accessibility gaps to this gateway and to nxdb serve --embodied (nexus-database). The two boards must read a report the same way and hide the same things, or the same report means something else on each. This run checks the new cross-language vector test and the whole gateway package around it.

## How it was run

go test ./internal/gateway/ -run TestNXDBGapsVector -count=1, then the whole package: go test ./internal/gateway/ -count=1, Linux cloud container, Go toolchain of the repository

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

TestNXDBGapsVector ok in 0.109 s. Whole package ok in 186.341 s, exit 0: 1,803 test functions and 10 fuzz targets, no failures. The vector covers 58 single report bodies and whether a board takes them, 360 reports of 14 reporters with the lists they lead to, and one signed report as nxdb serve wants it.

passed 1803, failed 0, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go test ./internal/gateway/ -count=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/p2p-gw-test.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_154729Z_gateway-embodied_4092e21`
