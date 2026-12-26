# 2026-12-26_163024Z_ci-replay_9097911 — The affected CI steps with pull requests 817 and 827 merged in

- **Date (UTC) / duration:** 2026-12-26T16:30:24Z / 814.2 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** 90979113f660c496dc95e6a420339f82f05d744b / not recorded
- **Area / components under test:** ci-replay (integration test)
- **Machine:** cloud container

## What was tested and why

817 (safety and trust fixes) and 827 (training board) change server.go and p2phands, which this branch changes too.

## How it was run

artifacts/replay.sh in a clean checkout of the merged tree: the steps of the jobs go (gateway and node, race detector), scripts, typescript (gateway-core) and sast as .github/workflows/ci-cd.yml writes them, the shared API cases with both gateways, and the tests that need a Redis server.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0 (tests); exit code 0; duration 814.2 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_163024Z_ci-replay_9097911`
