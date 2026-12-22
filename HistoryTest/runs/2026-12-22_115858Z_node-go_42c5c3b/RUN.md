# 2026-12-22_115858Z_node-go_42c5c3b — Whole node module after restoring NBS-36: gofmt, vet, race tests, build (CI job replay)

- **Date (UTC) / duration:** 2026-12-22T11:58:58Z / 107.0 s
- **Requested by / task or thread:** roadmap-audit thread (coordinator relay)
- **Commit / branch / PR:** 42c5c3b03fdcfee16afed0e397fe820015a2d580 / not recorded
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Replay of the CI job Go (P2P-AI-Nodes/Go) on commit 42c5c3b03, which puts back the work the squash of #761 removed, on top of current main with the DST-14 changes that landed since.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 1; duration 107.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `42c5c3b03fdc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/node-go-ci-replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_115858Z_node-go_42c5c3b`
