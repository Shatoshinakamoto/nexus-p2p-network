# 2026-12-20_103613Z_gateway_d8dec17 — Gateway paid chat jobs (NSR-33) + full Go CI job

- **Date (UTC) / duration:** 2026-12-20T10:36:13Z / 4.7 s
- **Requested by / task or thread:** NSR-33 paid jobs
- **Commit / branch / PR:** d8dec17ac0d5020004261bd911c0bef8dd30b0ac / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Paid chat flow against a fake x402 facilitator (pay_settle_test.go) and pay-quote tests; full go vet + go test -race ./... log attached.

## How it was run

GOTOOLCHAIN=auto (go1.27.5). cd P2P-AI-Gateways/Go && go test -race -count=1 -v -run 'Paid|Pay|TestConfigSchemaMatchesConfig' ./internal/gateway

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 13, failed 0, skipped 0 (tests); exit code 0; duration 4.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d8dec17ac0d5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nsr33-full-race.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_103613Z_gateway_d8dec17`
