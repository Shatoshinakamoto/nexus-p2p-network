# 2027-01-02_140551Z_directory-listing_bc86421 — Directory: cached list and ETag

- **Date (UTC) / duration:** 2027-01-02T14:05:51Z / 5.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** bc86421478109ea154e82c90102e13964f53d9a7 (plus uncommitted changes) / not recorded
- **Area / components under test:** directory-listing (unit test)
- **Machine:** cloud container

## What was tested and why

directory tests, and list timing before and after

## How it was run

npm test; dirperf.mjs against a local server with 100, 1000 and 5000 signed records

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

36 of 36 tests pass; 304 p50 at 5000 records 8.1 ms before, 0.5 ms after (before.txt, after.txt)

passed 36, failed 0, skipped 0; exit code 0; duration 5.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bc8642147810` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/after.txt`: test project as it was given to the test
- `projects/input/before.txt`: test project as it was given to the test
- `projects/input/dirperf.mjs`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_140551Z_directory-listing_bc86421`
