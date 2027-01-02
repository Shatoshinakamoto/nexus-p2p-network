# 2026-12-26_225359Z_bench_83854f9 — Go race tests of gateway, nodes and clients before the pull request

- **Date (UTC) / duration:** 2026-12-26T22:53:59Z / not recorded
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** 83854f9ed / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

go vet, go test -race and go build of the three Go modules, on the branch with main merged

## How it was run

go vet ./...; go test -race ./...; go build ./... in each module

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `83854f9ed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/go-gw.log`: log of the run
- `logs/go-nodes.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225359Z_bench_83854f9`
