# 2026-12-22_095137Z_embodied-people-first_3bbcfc4 — People-first remote hands (ENW-20)

- **Date (UTC) / duration:** 2026-12-22T09:51:37Z / 192.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3bbcfc4022d2ca18206592d609093513a2c8406a / not recorded
- **Area / components under test:** embodied-people-first (integration test)
- **Machine:** cloud container

## What was tested and why

Presence gate in the hands provider, gateway person_present flag and 409, p2phands presence flags; Windows type-check; full gateway package and node embodied packages

## How it was run

go vet (linux + GOOS=windows) and go test -count=1

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 161, failed 0, skipped 0 (tests); exit code 0; duration 192.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -count=1 ./cmd/p2phands ./embodiedhands ./embodiedscope && cd ../../P2P-AI-Gateways/Go && go test -count=1 ./internal/gateway

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_095137Z_embodied-people-first_3bbcfc4`
