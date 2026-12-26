# 2026-12-26_143748Z_ci-replay_a71dfdb — Code scan and its gate with the owner-only device list file

- **Date (UTC) / duration:** 2026-12-26T14:37:48Z / 277.1 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** a71dfdbfa4c0143b0944411967f2af3bd19496c8 / not recorded
- **Area / components under test:** ci-replay (integration test)
- **Machine:** cloud container

## What was tested and why

New Windows code in internal/fleet (file rights) is read by gosec; the gate must find nothing new.

## How it was run

artifacts/replay.sh in a clean checkout: the steps of the job sast as .github/workflows/ci-cd.yml writes them.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 277.1 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143748Z_ci-replay_a71dfdb`
