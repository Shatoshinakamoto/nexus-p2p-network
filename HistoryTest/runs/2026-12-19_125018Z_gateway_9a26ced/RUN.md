# 2026-12-19_125018Z_gateway_9a26ced — Gateway go vet + go test -race ./... with NSR-31 pay quotes

- **Date (UTC) / duration:** 2026-12-19T12:50:18Z / 4.0 s
- **Requested by / task or thread:** NSR-31 pay quotes
- **Commit / branch / PR:** 9a26ced3317c230e015b0ce7e6ccdaa552218932 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Full Go gateway suite after adding pay_quotes.go (signed x402 quotes), config/schema/route wiring.

## How it was run

cd P2P-AI-Gateways/Go && go test -race -count=1 -run 'Pay|TestConfigSchemaMatchesConfig' ./internal/gateway; full go vet ./... && go test -race -count=1 ./... log attached

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0 (tests); exit code 0; duration 4.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9a26ced3317c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nsr31-full-race.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_125018Z_gateway_9a26ced`
