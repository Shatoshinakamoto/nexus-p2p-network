# 2026-12-22_074911Z_gateway_e9812ab — SHP-N1 fleet membership log: CI replay after rebase onto NBS-39 (gofmt 1.27.5, vet, race tests, build, API docs, DCO)

- **Date (UTC) / duration:** 2026-12-22T07:49:11Z / 356.5 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** e9812abf9 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Gateway Go module with internal/fleet and fleet_log.go, rebased onto origin/main (NBS-39 gateway changes)

## How it was run

Go 1.27.5 toolchain as in CI: gofmt -l (must be empty), go vet ./..., go test -race -count=1 ./..., go build ./...; then scripts/check_api_docs.py and scripts/check_dco.py --range origin/main..HEAD from the repo root

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 6 (packages); exit code 0; duration 356.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e9812abf9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_074911Z_gateway_e9812ab`
