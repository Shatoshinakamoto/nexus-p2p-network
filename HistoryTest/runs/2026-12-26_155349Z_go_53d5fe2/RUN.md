# 2026-12-26_155349Z_go_53d5fe2 — Go modules with the race detector: gateway, node, client, with the training board

- **Date (UTC) / duration:** 2026-12-26T15:53:49Z / 9.4 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 53d5fe2c4b9feb040e8dd894a19a1a50aa45e0ea / not recorded
- **Area / components under test:** go (unit test)
- **Machine:** cloud container

## What was tested and why

What the CI job Go runs for each module: format, vet, tests with the race detector, build. (cached) marks a package whose code and inputs did not change since it passed on this machine the same day.

## How it was run

go 1.27, three modules side by side

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 70, failed 0, skipped 13 (packages); exit code 0; duration 9.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `53d5fe2c4b9f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_155349Z_go_53d5fe2`
