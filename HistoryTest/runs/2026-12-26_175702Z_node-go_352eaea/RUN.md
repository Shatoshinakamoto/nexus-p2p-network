# 2026-12-26_175702Z_node-go_352eaea — Shared tables, sealed forms and canvas (DSV-31, 32, 35)

- **Date (UTC) / duration:** 2026-12-26T17:57:02Z / 159.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 352eaea17c795848f129b7d615c61d9cfb34e101 / claude/project-thread-teq3go,PR815
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

All packages of the Go node module with the race detector: joining of tables and canvases, views, CSV, pictures, forms over several providers, hostile answers, inbox rules, p2phost page.

## How it was run

go test with the race detector

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 44, failed 0, skipped 10 (packages); exit code 0; duration 159.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `352eaea17c79` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_175702Z_node-go_352eaea`
