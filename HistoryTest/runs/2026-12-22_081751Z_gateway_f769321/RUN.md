# 2026-12-22_081751Z_gateway_f769321 — NBS-39/41 gateway: scores, stored model details, refusals

- **Date (UTC) / duration:** 2026-12-22T08:17:51Z / 51.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f769321ba6cfdb489eefd33006f72ab0136fc8a4 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Developer benchmark API answer carries verified scores; manifests survive restart and compaction; refusals; licence rule

## How it was run

go test -race -v ./internal/gateway -run TestBench

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 42, failed 0, skipped 1 (tests); exit code 0; duration 51.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f769321ba6cf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_081751Z_gateway_f769321`
