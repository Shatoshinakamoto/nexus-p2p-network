# 2026-12-12_183422Z_gateway_45796d6 — Gateway go test ./... after cap estimate template overhead

- **Date (UTC) / duration:** 2026-12-12T18:34:22Z / 187.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 45796d6cd72db49bb4e71654a1346d123a6defab / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

promptEstimate counts 4/message + 3 reply prime + 1 min output; TestTinyCapRefusesOneWordRequest, TestRequestAfterOvershootIsRefused

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped 6 (packages); exit code 0; duration 187.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `45796d6cd72d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_183422Z_gateway_45796d6`
