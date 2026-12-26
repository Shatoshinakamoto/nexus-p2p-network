# 2026-12-26_201518Z_go_c30cba9 — All Go tests with the race detector

- **Date (UTC) / duration:** 2026-12-26T20:15:18Z / 458.4 s
- **Requested by / task or thread:** distillation-thread
- **Commit / branch / PR:** c30cba99351763ddd52ed7253d260a47dbdf01ec / not recorded
- **Area / components under test:** go (unit test)
- **Machine:** cloud container

## What was tested and why

Training board repair; vet, gofmt, race tests and builds of the three modules.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 70, failed 0, skipped 13 (packages); exit code 0; duration 458.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c30cba993517` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_201518Z_go_c30cba9`
