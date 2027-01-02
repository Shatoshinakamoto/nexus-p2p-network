# 2026-12-26_160810Z_node-go_ff2c40f — Shared pages, guests and the limits file in every lending program (DSV-30, 70, 72)

- **Date (UTC) / duration:** 2026-12-26T16:08:10Z / 165.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ff2c40fb817ac7faec199590865e842de521b084 / claude/project-thread-teq3go, PR 815
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

All packages of the Go node module with the race detector: the shared document (400 random orders, hostile copies), pages over several providers, roles, two computers of one person, guests, p2phost page and limits, and the limits file in p2pshard, p2pegress and p2phands.

## How it was run

go test with the race detector on Linux in the cloud.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 1; duration 165.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -race -timeout 45m ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_160810Z_node-go_ff2c40f`
