# 2027-01-02_134451Z_ci_fb16371 — The allow-list relay test after its repair, 60 times with the race detector

- **Date (UTC) / duration:** 2027-01-02T13:44:51Z / 61.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fb16371afcf566604ddb84035f7d6fa35b8d4cd8 / not recorded
- **Area / components under test:** ci (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 61.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fb16371afcf5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_134451Z_ci_fb16371`
