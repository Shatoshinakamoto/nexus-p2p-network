# 2026-12-12_133847Z_gateway_c6873cf — PRC-B-39 session revocation + revocation feed: gateway module vet and full tests

- **Date (UTC) / duration:** 2026-12-12T13:38:47Z / 173.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c6873cf0b9b0e50ed72aafb7f630a8f62a05ea10 (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Go gateway module (accounts + gateway packages) after PRC-B-39: pairwise sid, session-end revocations, GET /v1/revocations feed, gateway feed poller with fail-closed staleness, fed_acct_sessions

## How it was run

go vet ./... then go test ./... -count=1 in P2P-AI-Gateways/Go

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 1; duration 173.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `c6873cf0b9b0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_133847Z_gateway_c6873cf`
