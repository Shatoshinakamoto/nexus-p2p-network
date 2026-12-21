# 2026-12-21_113202Z_gateway_14c1e23 — NSR-37 live read of the 12 exchange tickers (ETH)

- **Date (UTC) / duration:** 2026-12-21T11:32:02Z / 2.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 14c1e23edd068ff50a68fbb1ef563639ea1dad7c (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

TestPayPriceLiveExchanges reads the real public ticker of each of the 12 PAY-registry exchanges for ETH in USD/USDT through pay_prices.go and takes the median of the first six (min 3 fresh, 1 % spread).

## How it was run

NEXUS_LIVE_PRICES=1 go test -count=1 -v -run PayPriceLive ./internal/gateway from the cloud container (agent proxy egress).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 2.4 s.

## Failures and analysis

Binance (HTTP 451, restricted location per its terms) and Bybit (HTTP 403, country block) refuse this host; expected, reported not failed.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `14c1e23edd06` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_113202Z_gateway_14c1e23`
