# 2026-12-26_141049Z_node-go_03850ed — Audit planner and offline lab: whole node suite

- **Date (UTC) / duration:** 2026-12-26T14:10:49Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 03850ed9d0946cf0923b8e32c747f9b933e940d2 / claude/project-thread-8ifzon
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

auditplan, the lab's checks for every kind of project, and the read that cannot leave the project.

## How it was run

go test -race ./... in P2P-AI-Nodes/Go.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

41 packages with tests pass with the race detector. TestRealToolsOffline skips scanners that are not installed; with gosec 2.31.0 on the PATH it fails here and in the same way on unchanged main (the fixture package cannot be loaded without a network).

passed 41, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `03850ed9d094` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nodes.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141049Z_node-go_03850ed`
