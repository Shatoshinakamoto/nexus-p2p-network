# 2026-12-26_181341Z_go_8d1ee0c — All three Go modules with the race detector: carry command, repeat and effect records

- **Date (UTC) / duration:** 2026-12-26T18:13:41Z / 550.3 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 8d1ee0cbe62ef730449177034a5213fe67e91aa2 / not recorded
- **Area / components under test:** go (unit test)
- **Machine:** cloud container

## What was tested and why

Format, vet, race tests and build of gateway, nodes and clients with p2pai train carry (LTS-8), the records of a repeat (LTS-7) and of a benchmark effect (DST-8) in reader and board.

## How it was run

/tmp/dp/go_all.sh: gofmt -l, go vet, go test -race, go build per module

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 70, failed 0, skipped 13 (packages); exit code 0; duration 550.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8d1ee0cbe62e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_181341Z_go_8d1ee0c`
