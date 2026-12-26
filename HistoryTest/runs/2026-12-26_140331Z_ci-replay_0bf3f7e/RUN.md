# 2026-12-26_140331Z_ci-replay_0bf3f7e — The affected parts of the CI workflow once more after merging main (gateway stop and file locks, pull request 773)

- **Date (UTC) / duration:** 2026-12-26T14:03:31Z / 818.2 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** 0bf3f7e0767ffc26c1994b3ec947cdf90fe3468c / not recorded
- **Area / components under test:** ci-replay (integration test)
- **Machine:** cloud container

## What was tested and why

Pull request 773 changed server.go, core.go and other gateway files that this branch changes too. The merged tree is checked before it is pushed.

## How it was run

artifacts/replay.sh in a clean checkout of the merge commit: the steps of the jobs go (gateway, race detector), scripts, typescript (gateway-core) and sast as .github/workflows/ci-cd.yml writes them, the TypeScript and shared API lines of scripts/test-all.sh, and the gateway tests that need a Redis server. The deliberate faults of run 2026-12-26_133427Z_ci-replay_e2a4b95 were not repeated. Not possible here: container builds, Compose stacks, Windows and macOS.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0 (tests); exit code 0; duration 818.2 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_140331Z_ci-replay_0bf3f7e`
