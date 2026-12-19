# 2026-12-19_133800Z_ci-local_09abe4c — Local replay of CI test-all (Linux) before pushing

- **Date (UTC) / duration:** 2026-12-19T13:38:00Z / not recorded
- **Requested by / task or thread:** thread-sync-repos-fix-ci
- **Commit / branch / PR:** 09abe4c9 / not recorded
- **Area / components under test:** ci-local (integration test)
- **Machine:** cloud container

## What was tested and why

Owner asked for the GitHub Actions workflow to pass locally before any push. This is scripts/test-all.sh on Linux at the fix commit.

## How it was run

bash scripts/test-all.sh in the cloud container (Go 1.27.5, Python 3.13, Rust stable, Node 22). Outbound downloads go through a proxy that refuses github.com archive downloads.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Go 129 passed; gateway conformance passed; Clients TS/Python passed; Node Rust all ok; Python 1082 passed, 8 skipped; Node TS passed. Node C++ configure stopped: FetchContent download of nlohmann/json from github.com refused by the container proxy (environment, not code). C++ and Web re-run in the next run with offline sources.

passed 1211, failed 0, skipped 8.

## Failures and analysis

Node C++ CMake configure: dependency download refused by the cloud proxy (403).

## Verdict: partial

No reason recorded.

## How to reproduce

bash scripts/test-all.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/test-all-linux.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_133800Z_ci-local_09abe4c`
