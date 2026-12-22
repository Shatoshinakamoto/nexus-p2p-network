# 2026-12-22_084106Z_gateway_db16a8d — NXDB-58 network record fixes on newest main: affected Go packages

- **Date (UTC) / duration:** 2026-12-22T08:41:06Z / 300.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** db16a8dcc405ad6c1a02f221b6eeedab5cdd7908 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Gateway, embodiedpack, node, fleet and reach packages after main moved

## How it was run

Go 1.27.5: gofmt, go vet and go build of both modules, go test -race of the affected packages

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 17, failed 0, skipped 12 (packages); exit code 0; duration 300.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `db16a8dcc405` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_084106Z_gateway_db16a8d`
