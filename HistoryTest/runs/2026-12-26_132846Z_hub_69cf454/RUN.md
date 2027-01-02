# 2026-12-26_132846Z_hub_69cf454 — Gateway test suite with one score per pack (CSH-37)

- **Date (UTC) / duration:** 2026-12-26T13:28:46Z / 204.4 s
- **Requested by / task or thread:** Community sharing hub thread
- **Commit / branch / PR:** 69cf4544a2a8d797b5954b40e83bb407fc61712d / claude/project-thread-1v2ag8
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

passed 2475, failed 0, skipped 19 (tests); exit code 0; duration 204.4 s.

## Failures and analysis

See the log.

## Verdict: pass

The command ended with exit code 0.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_132846Z_hub_69cf454`
