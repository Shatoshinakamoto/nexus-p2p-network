# 2026-12-26_133427Z_ci-replay_e2a4b95 — Token counts of nodes limited, monthly cap in the TypeScript gateway: the affected parts of the CI workflow, run before 

- **Date (UTC) / duration:** 2026-12-26T13:34:27Z / 1011.3 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** e2a4b95da7a55453225656aac965bc6d99793f36 / not recorded
- **Area / components under test:** ci-replay (integration test)
- **Machine:** cloud container

## What was tested and why

Both gateways limit the token counts that a node reports before a key is charged, the TypeScript gateway refuses a chat that cannot fit into its key's month, and CI on Linux checks the shared API cases with both gateways. Also five deliberate faults for the strict reading of skills in the embodied commons, which had not been recorded.

## How it was run

artifacts/replay.sh in a clean checkout of the commit: the steps of the jobs go (gateway), scripts, typescript (gateway-core) and sast as .github/workflows/ci-cd.yml writes them, the TypeScript and shared API lines of scripts/test-all.sh, the gateway tests that need a Redis server, and artifacts/faults.py, which puts one fault at a time into the code and expects a test to fail. Nodes, clients and the offline lab ran on 6f8a97863 (run 2026-12-26_125016Z_ci-replay_6f8a978) and were not changed since. Not possible here: container builds, Compose stacks, Windows and macOS.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0 (tests); exit code 0; duration 1011.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

TOOLS=<folder of artifacts> GOBIN127=<bin of Go 1.27.5> SCANNERS=<folder with bandit 1.9.4 and semgrep 1.184.0> SCAN_GOPATH=<GOPATH with bin/gosec v2.31.0> OUT=<folder for logs> bash replay.sh, from the root of the repository

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/faults.py`: other evidence
- `artifacts/replay.sh`: other evidence
- `artifacts/replay_ci.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_133427Z_ci-replay_e2a4b95`
