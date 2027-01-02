# 2026-12-26_164423Z_gateway_76a855a — An error answer leaves a fully read request alone; main (817) merged

- **Date (UTC) / duration:** 2026-12-26T16:44:23Z / 5.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 76a855a7fb987f36a7de67fa6adecac5125152b1 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Cause of three red Windows runs of scripts/test-all: drainRejected set a read deadline on a request already read to its end. New test fails without the fix; full gateway and node suites, SAST gate and website tests passed on the same code.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 48, failed 0, skipped 0 (tests); exit code 0; duration 5.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `76a855a7fb98` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_164423Z_gateway_76a855a`
