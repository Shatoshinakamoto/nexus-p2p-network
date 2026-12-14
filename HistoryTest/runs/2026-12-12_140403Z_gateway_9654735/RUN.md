# 2026-12-12_140403Z_gateway_9654735 — PRC-G-12 gateway zstd negotiation and bounded decode

- **Date (UTC) / duration:** 2026-12-12T14:04:03Z / 1.8 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 965473537bedf5e32c190d4fa87a1a2c0729160b (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

decodeResult zstd off by default, hash check, bomb refusal, per-peer negotiation

## How it was run

go test -run Zstd ./internal/gateway

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 1.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `965473537bed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_140403Z_gateway_9654735`
