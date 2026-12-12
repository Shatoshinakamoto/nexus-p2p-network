# 2026-12-12_134438Z_gateway-race_7497182 — PRC-B-39 race detector on accounts + feed/session tests

- **Date (UTC) / duration:** 2026-12-12T13:44:38Z / 58.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 749718248e73ecaefc4c53193be7538c0312e29f / not recorded
- **Area / components under test:** gateway-race (unit test)
- **Machine:** cloud container

## What was tested and why

go test -race for the accounts package and the gateway feed, session and hub account tests

## How it was run

go test -race -count=1

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (packages); exit code 0; duration 58.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `749718248e73` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134438Z_gateway-race_7497182`
