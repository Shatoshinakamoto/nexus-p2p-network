# 2026-12-26_130944Z_node-go_7500757 — Peer hosting: sites and private files, also through a relay

- **Date (UTC) / duration:** 2026-12-26T13:09:44Z / 5.9 s
- **Requested by / task or thread:** decentralized-services-thread
- **Commit / branch / PR:** 7500757cd3e7c16e0fa21ac5731bb9aa8c87f94f / claude/project-thread-teq3go
- **Area / components under test:** node-go (e2e test)
- **Machine:** cloud container

## What was tested and why

The new p2phost command and its library (DSV-02, 03, 05, 10-13, 71), with the packages it changed: publishing, serving, copies, checks, recovery, hostile providers and strangers, limits, and the whole way through an in-process relay.

## How it was run

go test -race -v on one cloud Linux machine with Go 1.27.5; real TLS sessions on the loopback interface, no mocks.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 144, failed 0, skipped 1 (tests); exit code 0; duration 5.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -race -v ./internal/peerhost ./cmd/p2phost ./sharestore ./internal/benchprov ./internal/diskfree

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_130944Z_node-go_7500757`
