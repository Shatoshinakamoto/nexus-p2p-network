# 2026-12-26_142324Z_ci-replay_ba30c5c — CI steps for the Go node, the scripts and the code scan with ENW-37 merged in

- **Date (UTC) / duration:** 2026-12-26T14:23:24Z / 367.7 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** ba30c5c9901a3d86dbbd0c6eb7576e02b9310c16 / not recorded
- **Area / components under test:** ci-replay (integration test)
- **Machine:** cloud container

## What was tested and why

ENW-37 changes the Go node and documents; main brought site changes. These jobs of the workflow can be affected.

## How it was run

artifacts/replay.sh in a clean checkout: the steps of the jobs go (node, race detector), scripts and sast as .github/workflows/ci-cd.yml writes them. The gateway jobs passed in 2026-12-26_140331Z_ci-replay_0bf3f7e and their code has not changed since.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 367.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

TOOLS=<folder of artifacts> GOBIN127=<bin of Go 1.27.5> SCANNERS=<folder with bandit 1.9.4 and semgrep 1.184.0> SCAN_GOPATH=<GOPATH with bin/gosec v2.31.0> OUT=<folder for logs> bash replay.sh, from the root of the repository

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/replay.sh`: other evidence
- `artifacts/replay_ci.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142324Z_ci-replay_ba30c5c`
