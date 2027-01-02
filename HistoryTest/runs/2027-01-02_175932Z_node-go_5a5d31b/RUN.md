# 2027-01-02_175932Z_node-go_5a5d31b — Node package tests with the event-counting A1 stream test

- **Date (UTC) / duration:** 2027-01-02T17:59:32Z / 60.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5a5d31b296e5447fb5b0ff72f55f75fa2deccb90 / not recorded
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

go test of internal/node; also 200 repeats of the A1 test at 1 and 4 CPUs passed, and with maxBatchTokens=8 it failed with 26 events

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 60.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5a5d31b296e5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_175932Z_node-go_5a5d31b`
