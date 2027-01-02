# 2027-01-02_131709Z_ci_993b0f1 — SHP-N8 and SHP-N9: workflow replay before the push

- **Date (UTC) / duration:** 2027-01-02T13:17:09Z / 1341.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 993b0f1a930d2c2e7aecd92c2ebdc5a5e4367f4a / not recorded
- **Area / components under test:** ci (integration test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 1; duration 1341.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `993b0f1a930d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_131709Z_ci_993b0f1`
