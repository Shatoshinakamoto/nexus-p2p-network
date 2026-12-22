# 2026-12-22_083018Z_gateway_8516de1 — NXDB-58 network record fixes rebased onto main: affected Go packages

- **Date (UTC) / duration:** 2026-12-22T08:30:18Z / 291.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8516de1dfa6806d650b73f28abcb5977ce118bea / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Gateway and embodiedpack after main moved (benchmark answers, hub mirrors)

## How it was run

Go 1.27.5: gofmt, go vet and go build of both modules, go test -race of the gateway packages and embodiedpack; API docs and DCO checks

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 4 (packages); exit code 0; duration 291.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8516de1dfa68` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_083018Z_gateway_8516de1`
