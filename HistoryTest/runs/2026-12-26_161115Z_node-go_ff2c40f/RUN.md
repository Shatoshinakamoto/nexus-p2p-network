# 2026-12-26_161115Z_node-go_ff2c40f — Offline lab package again, without the scanners on the PATH

- **Date (UTC) / duration:** 2026-12-26T16:11:15Z / 3.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ff2c40fb817ac7faec199590865e842de521b084 / claude/project-thread-teq3go, PR 815
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

The one package that failed in the run before, internal/lab.

## How it was run

The same command for this package, with the usual PATH.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 3.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Nodes/Go && go test -race ./internal/lab

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161115Z_node-go_ff2c40f`
