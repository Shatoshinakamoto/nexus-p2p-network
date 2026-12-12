# 2026-12-12_155731Z_gateway_7104787 — gateway split: registry, api and agent leaf slices (R-3 steps 4-6)

- **Date (UTC) / duration:** 2026-12-12T15:57:31Z / 0.6 s
- **Requested by / task or thread:** claude-thread
- **Commit / branch / PR:** 7104787face1e2329dbcd8c916fd6fe311a1b343 (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 17, failed 0, skipped 6 (packages); exit code 0; duration 0.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7104787face1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_155731Z_gateway_7104787`
