# 2026-12-22_064942Z_gateway_d2a0f90 — NBS-19 bench log route + bench tests (race)

- **Date (UTC) / duration:** 2026-12-22T06:49:42Z / 49.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d2a0f901eb2807a0510b159de4aee397ac4ba7ad (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

go test -race on the gateway bench tests incl. 2 new TestBenchLog tests (admin-only paging, byte-identical lines, replica-style chain/sig check)

## How it was run

go test -race -count=1 -run 'TestBench' ./internal/gateway

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 49.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d2a0f901eb28` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_064942Z_gateway_d2a0f90`
