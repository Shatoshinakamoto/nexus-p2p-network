# 2026-12-21_112656Z_gateway_14c1e23 — NSR-37 exchange price feeds: gateway go test -race (all packages)

- **Date (UTC) / duration:** 2026-12-21T11:26:56Z / 296.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 14c1e23edd068ff50a68fbb1ef563639ea1dad7c (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Gateway Go module after adding pay_prices.go (exchange ticker price feeds for non-pegged quote assets): parsers on recorded answers of all 12 exchanges, hostile numbers, feed validation, median/spread/staleness, refused redirect and oversized answers, rounding and u64/uint256 limits, priced quotes and 503 when no price, plus every existing package.

## How it was run

go test -race -count=1 ./... in P2P-AI-Gateways/Go (Go 1.27.5 via GOTOOLCHAIN=auto), working tree with the NSR-37 change uncommitted on top of HEAD.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 6 (packages); exit code 0; duration 296.9 s.

## Failures and analysis

None recorded.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_112656Z_gateway_14c1e23`
