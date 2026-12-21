# 2026-12-21_130828Z_gateway_62a1258 — Gateway race suite with federation co-signed paid jobs (NSR-33f)

- **Date (UTC) / duration:** 2026-12-21T13:08:28Z / 313.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 62a12582ae600824fee1e825866025548f3233d2 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Full gateway Go suite with the race detector after adding GATEWAY_PAY_FEDERATION_PAYOUT and member co-signing (pay_federation.go). pay_federation_test.go covers the signature round trip and refusals, the config switch, raw members (co-signed and five not-co-signed cases) and a real member gateway end to end.

## How it was run

go test -race -count=1 ./... in P2P-AI-Gateways/Go, Go 1.27.5 via GOTOOLCHAIN=auto

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 6 (packages); exit code 0; duration 313.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_130828Z_gateway_62a1258`
