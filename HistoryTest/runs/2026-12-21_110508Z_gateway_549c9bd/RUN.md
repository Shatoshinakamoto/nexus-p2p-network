# 2026-12-21_110508Z_gateway_549c9bd — NSR-36 Solana quote extras (feePayer, tokenProgram, decimals, memo)

- **Date (UTC) / duration:** 2026-12-21T11:05:08Z / 301.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 549c9bdda6e91c43791deeea64d5054d884963d8 (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Gateway Go module tests with race detector, incl. new TestPayQuoteSolanaExtra and Solana price-list refusals

## How it was run

cd P2P-AI-Gateways/Go && go test -race -count=1 ./...

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 6 (packages); exit code 0; duration 301.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && GOTOOLCHAIN=auto go test -race -count=1 ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_110508Z_gateway_549c9bd`
