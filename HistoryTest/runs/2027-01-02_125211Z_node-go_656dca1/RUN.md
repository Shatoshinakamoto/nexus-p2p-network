# 2027-01-02_125211Z_node-go_656dca1 — Go node race suite after the resident head fix

- **Date (UTC) / duration:** 2027-01-02T12:52:11Z / 105.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 656dca1539f28b907eda74dd4fa9a120817feae9 / PR 823
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 47, failed 0, skipped 9 (packages); exit code 0; duration 105.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `656dca1539f2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_125211Z_node-go_656dca1`
