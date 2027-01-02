# 2027-01-02_120810Z_gateway_eb61a87 — Pull request 842 on today's main: shared cases and the two node packages

- **Date (UTC) / duration:** 2027-01-02T12:08:10Z / 177.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** eb61a874c814355418c97f32e0f6f67d9092563a / not recorded
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

Shared API cases on go and dts; checker tests; fleetci and webrunner with vet for Windows.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 177.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `eb61a874c814` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_120810Z_gateway_eb61a87`
