# 2026-12-21_114943Z_node-go_7197867 — NSR-33b node package re-run after updating the features assertion

- **Date (UTC) / duration:** 2026-12-21T11:49:43Z / 78.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 71978676f8ff3174f2d014bdb195a9521c2499e9 (plus uncommitted changes) / not recorded
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Re-run of the one failing package (internal/node) after TestEmbedVectors was updated to expect job_attest_v1 as the third capabilities feature.

## How it was run

go test -race -count=1 ./internal/node in P2P-AI-Nodes/Go.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 78.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `71978676f8ff` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_114943Z_node-go_7197867`
