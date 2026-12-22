# 2026-12-22_040243Z_gateway-coord-priority_a23c8d7 — Go gateway CI job replay after SHP-N5 person-first machine leases

- **Date (UTC) / duration:** 2026-12-22T04:02:43Z / 387.8 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** a23c8d751 / not recorded
- **Area / components under test:** gateway-coord-priority (unit test)
- **Machine:** cloud container

## What was tested and why

Gateway module: new coord_priority.go (classes, take-over, disconnect, watchers) plus every gateway package

## How it was run

CI go job replayed with Go 1.27.5: gofmt -l, go vet ./..., go test -race ./..., go build ./...

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 6 (packages); exit code 0; duration 387.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a23c8d751` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_040243Z_gateway-coord-priority_a23c8d7`
