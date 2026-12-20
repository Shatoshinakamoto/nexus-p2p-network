# 2026-12-20_110719Z_gateway_adb7893 — Pay quotes EIP-712 domain + receipt vector (NSR-32 support)

- **Date (UTC) / duration:** 2026-12-20T11:07:19Z / 4.1 s
- **Requested by / task or thread:** Plan network model selection and 9router support thread
- **Commit / branch / PR:** adb7893f3149f27752262278d7e0f43fc1b5cc01 (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

EVM price-list entries need the token's EIP-712 name/version, carried in quote extra; new shared NEXUS-PAY-RECEIPT-v1 vector for 9Router

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 14, failed 0, skipped 0 (tests); exit code 0; duration 4.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `adb7893f3149` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_110719Z_gateway_adb7893`
