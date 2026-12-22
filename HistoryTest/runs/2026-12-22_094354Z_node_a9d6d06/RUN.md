# 2026-12-22_094354Z_node_a9d6d06 — Go node module on the final merged code: all tests with the race detector

- **Date (UTC) / duration:** 2026-12-22T09:43:54Z / 105.5 s
- **Requested by / task or thread:** DST-10a
- **Commit / branch / PR:** a9d6d06328c8dd67aada4c52dd8f34a7b24c2269 / claude/project-thread-tt1cxu
- **Area / components under test:** node (unit test)
- **Machine:** cloud container

## What was tested and why

Last check before pull request 758 is merged: the distillation record reader with main as of 2026-12-22 09:45Z (relay directory, guardrail fix).

## How it was run

go test -race -count=1 ./... in P2P-AI-Nodes/Go on 4 cloud cores; gofmt and go vet ./... beside it (both clean).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 36, failed 0, skipped 9 (packages); exit code 0; duration 105.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a9d6d06328c8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_094354Z_node_a9d6d06`
