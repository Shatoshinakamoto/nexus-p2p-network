# 2026-12-26_131443Z_hub_c78fec6 — Gateway test suite with one score per pack (CSH-37)

- **Date (UTC) / duration:** 2026-12-26T13:14:43Z / 220.0 s
- **Requested by / task or thread:** Community sharing hub thread
- **Commit / branch / PR:** c78fec68eed1c2077902608f6d68660d4efb4a1d / claude/project-thread-1v2ag8
- **Area / components under test:** hub (unit test)
- **Machine:** cloud container

## What was tested and why

Packs take no hub votes: new test TestHubPacksTakeNoVotes, plus the gateway's whole Go test suite for regressions.

## How it was run

go vet and go test over every package of P2P-AI-Gateways/Go, one after the other in one command.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See the counts and the log.

passed 2474, failed 1, skipped 19 (tests); exit code 1; duration 220.0 s.

## Failures and analysis

See the log.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

cd P2P-AI-Gateways/Go && go vet ./... && go test -count=1 -v ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_131443Z_hub_c78fec6`
