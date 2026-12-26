# 2026-12-26_165939Z_gateway-ts_ab7755b — TypeScript gateway and gateway conformance

- **Date (UTC) / duration:** 2026-12-26T16:59:39Z / 14.7 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** ab7755b005effcc3972d8ed58c9a503923b8ff27 / not recorded
- **Area / components under test:** gateway-ts (other test)
- **Machine:** cloud container

## What was tested and why

The TypeScript gateway's own tests with the changed admin page, then the conformance suite

## How it was run

npm test, conformance/run.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0 (tests); exit code 0; duration 14.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ab7755b005ef` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_165939Z_gateway-ts_ab7755b`
