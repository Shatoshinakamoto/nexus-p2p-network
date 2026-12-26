# 2026-12-26_162254Z_fuzz_dd9ccf1 — All 36 Go fuzz tests, ten seconds each

- **Date (UTC) / duration:** 2026-12-26T16:22:54Z / not recorded
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** dd9ccf15e8b7e99674b4eadd6588a17c2ae5583d / claude/network-9router-sign-in-1798300428
- **Area / components under test:** fuzz (other test)
- **Machine:** cloud container

## What was tested and why

scripts/fuzz_all.py finds and runs every Go fuzz test of both modules (PRC-B-06)

## How it was run

Both modules at the same time, 10 seconds a test, on a machine with 4 processors. Run with the script before its commit; only the way it stops a hung test on Windows changed afterwards.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 36, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Both calls ended with exit code 0

## How to reproduce

Check out commit `dd9ccf15e8b7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/fz_g.txt`: log of the run
- `logs/fz_n.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_162254Z_fuzz_dd9ccf1`
