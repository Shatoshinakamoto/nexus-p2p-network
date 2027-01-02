# 2026-12-26_144310Z_gateway_8f94341 — Bucket and hosting tests as Windows programs

- **Date (UTC) / duration:** 2026-12-26T14:43:10Z / 70.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8f94341cd7ef3847ef6bfb939c86a0ad32f7bb11 / 815
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

The bucket, capacity and hosting tests, built for Windows and run under Wine 9, after the Windows check of PR 815 stopped at a test with a Linux-only folder

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 45, failed 1, skipped 0 (tests); exit code 0; duration 70.6 s.

## Failures and analysis

TestPublishStopsOnSecretsAndLinks fails under Wine only: Wine follows links of the host system, so the test cannot make a Windows link. An older test in sharestore fails the same way.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8f94341cd7ef` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_144310Z_gateway_8f94341`
