# 2026-12-26_205649Z_go_1f3be89 — Go client: the state file of p2pai train without a hard link

- **Date (UTC) / duration:** 2026-12-26T20:56:49Z / 3.2 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 1f3be89b8392852acf0630796252561992c2c84b / not recorded
- **Area / components under test:** go (unit test)
- **Machine:** cloud container

## What was tested and why

All packages of the Go client with the race detector, after the repair of 'board-state.json cannot be written' on Windows; the Windows build is vetted. The repeat on Windows itself is a PC run.

## How it was run

gofmt, go vet for Linux and Windows, go test -race

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (packages); exit code 0; duration 3.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1f3be89b8392` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_205649Z_go_1f3be89`
