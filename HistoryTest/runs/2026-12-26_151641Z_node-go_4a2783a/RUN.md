# 2026-12-26_151641Z_node-go_4a2783a — Go node module: all packages, with the limits file, takedown and signed prices

- **Date (UTC) / duration:** 2026-12-26T15:16:41Z / 263.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4a2783a3b9a44774165b41328dfe3d77ac66182c (plus uncommitted changes) / claude/project-thread-teq3go
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Every test of P2P-AI-Nodes/Go after DSV-22, 72, 81 and 92

## How it was run

go test -race over all packages; providers, gateways and websites are test doubles in the same process

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 43, failed 0, skipped 10 (packages); exit code 0; duration 263.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -race ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_151641Z_node-go_4a2783a`
