# 2026-12-26_165939Z_gateway-go_ab7755b — Go gateway: lists in the config wizard, and main merged in

- **Date (UTC) / duration:** 2026-12-26T16:59:39Z / 224.9 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** ab7755b005effcc3972d8ed58c9a503923b8ff27 / not recorded
- **Area / components under test:** gateway-go (other test)
- **Machine:** cloud container

## What was tested and why

Every package of the Go gateway module (UIX-30)

## How it was run

go test ./...

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 28, failed 0, skipped 5 (packages); exit code 0; duration 224.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ab7755b005ef` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_165939Z_gateway-go_ab7755b`
