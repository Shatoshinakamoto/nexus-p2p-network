# 2026-12-26_220140Z_go_593fe71 — All Go tests with the race detector after merging main 9eac6e7c

- **Date (UTC) / duration:** 2026-12-26T22:01:40Z / 514.5 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 593fe716576f710fad70380d619ee3d09dfc1eac / not recorded
- **Area / components under test:** go (unit test)
- **Machine:** cloud container

## What was tested and why

Gateway, nodes and client in the state of pull request 834 with main 9eac6e7c taken in.

## How it was run

gofmt, go vet, go test -race and go build in the three Go modules, as in .github/workflows/ci-cd.yml

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 76, failed 0, skipped 14 (packages); exit code 0; duration 514.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `593fe716576f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_220140Z_go_593fe71`
