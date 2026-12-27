# 2026-12-26_125016Z_ci-replay_6f8a978 — The parts of the CI workflow that this change can affect, run before the pull request, and the offline lab with its new 

- **Date (UTC) / duration:** 2026-12-26T12:50:16Z / 930.5 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** 6f8a97863a2092172eec140e930e5ceb406eff55 / not recorded
- **Area / components under test:** ci-replay (integration test)
- **Machine:** cloud container

## What was tested and why

The pull request with the release workflow repair, the whole reading of button names in the embodied commons, and gosec v2.31.0 in the offline lab. The owner's rule is that the checks of GitHub pass locally before a push.

## How it was run

artifacts/replay.sh in a clean checkout of the commit: the steps of the jobs go, scripts and sast exactly as .github/workflows/ci-cd.yml writes them (artifacts/replay_ci.py), the Dockerfile rules, both Go tools of the lab image built from deploy/lab/gotools, the lab's tests and its end-to-end script without a network with six real tools, and the gateway tests that need a Redis server. Not run here, because nothing they read was changed: Rust, C++, TypeScript, web, desktop, Python packages, dependency scans of unchanged lock files. Not possible here: container builds and Compose stacks (no container engine), Windows and macOS.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 0 (tests); exit code 0; duration 930.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

TOOLS=<folder of artifacts> GOBIN127=<bin of Go 1.27.5> SCANNERS=<folder with bandit 1.9.4 and semgrep 1.184.0> SCAN_GOPATH=<GOPATH with bin/gosec v2.31.0> LAB_TOOLS=<folder with the lab's semgrep and bandit> GOVULN=<govulncheck v1.9.0> OUT=<folder for logs> bash replay.sh, from the root of the repository

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/replay.sh`: other evidence
- `artifacts/replay_ci.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_125016Z_ci-replay_6f8a978`
