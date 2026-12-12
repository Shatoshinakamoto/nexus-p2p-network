# 2026-12-12_135611Z_accounts_d41c19c — Email verification: accounts package vet, tests and race detector

- **Date (UTC) / duration:** 2026-12-12T13:56:11Z / 8.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d41c19c8a6cac0d75efa59e5b948672f00dd7b3a / not recorded
- **Area / components under test:** accounts (unit test)
- **Machine:** cloud container

## What was tested and why

internal/accounts with email verification (email.go): settings, header injection, link flow over HTTP, limits, failing mailer, require mode, SMTP mailer against a loopback relay, password file

## How it was run

go vet ./internal/accounts ./cmd/p2p-accounts; go test -race -count=1 ./internal/accounts; go build ./...

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 39, failed 0, skipped 0 (tests); exit code 0; duration 8.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d41c19c8a6ca` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_135611Z_accounts_d41c19c`
