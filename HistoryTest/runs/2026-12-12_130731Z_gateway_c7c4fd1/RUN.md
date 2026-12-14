# 2026-12-12_130731Z_gateway_c7c4fd1 — Gateway full unit suite with GATEWAY_REACH_MODE (PRC-B-38)

- **Date (UTC) / duration:** 2026-12-12T13:07:31Z / 163.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c7c4fd17 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

go test ./internal/gateway: whole gateway package incl. new TestReachMode* (parse, auto unchanged, public, off, never enables, admin stats view); PRC-B-38 reach mode switch

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 163.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c7c4fd17` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_130731Z_gateway_c7c4fd1`
