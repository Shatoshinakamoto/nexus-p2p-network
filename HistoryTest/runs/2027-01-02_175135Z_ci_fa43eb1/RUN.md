# 2027-01-02_175135Z_ci_fa43eb1 — PR 818 after merging main (PR 891): test-all, desktop job, browser checks, gateway race tests

- **Date (UTC) / duration:** 2027-01-02T17:51:35Z / 1328.9 s
- **Requested by / task or thread:** Easy-use interfaces thread
- **Commit / branch / PR:** fa43eb129f1aaa0d7bfbeea948092c0d9e68cbaf / 818
- **Area / components under test:** ci (integration test)
- **Machine:** cloud container

## What was tested and why

The easy-use branch merged with main and repaired, before its push.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 23, failed 0, skipped 0 (tests); exit code 4; duration 1328.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 4.

## How to reproduce

Check out commit `fa43eb129f1a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_175135Z_ci_fa43eb1`
