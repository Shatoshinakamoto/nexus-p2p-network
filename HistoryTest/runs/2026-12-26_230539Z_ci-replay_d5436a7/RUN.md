# 2026-12-26_230539Z_ci-replay_d5436a7 — The workflow on the merged tree before the merge of pull request 819

- **Date (UTC) / duration:** 2026-12-26T23:05:39Z / 1177.3 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** d5436a7af8287552e59e7b5105a2f8d752b4645b / not recorded
- **Area / components under test:** ci-replay (integration test)
- **Machine:** cloud container

## What was tested and why

Main at e37f21964 (829, 834, 836, 837, 838, 840 and more) merged in. keeper_windows.go was joined by hand: this branch and main both changed it.

## How it was run

artifacts/replay.sh in a clean checkout: the jobs of .github/workflows/ci-cd.yml that can run here. Not run: Rust, C++, desktop, web and container jobs (no file of theirs differs from main), test-all as one script, trivy, and the Windows jobs.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0 (tests); exit code 0; duration 1177.3 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_230539Z_ci-replay_d5436a7`
