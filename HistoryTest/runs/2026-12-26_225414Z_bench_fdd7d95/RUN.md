# 2026-12-26_225414Z_bench_fdd7d95 — Desktop benchmark provider kit on a nearly full disk

- **Date (UTC) / duration:** 2026-12-26T22:54:14Z / not recorded
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** fdd7d9529 / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

The provider got no work: free disk minus its 5 GB floor was below the 1538 MB the job needs. Caused by this machine, not the code; passed after freeing disk.

## How it was run

scripts/real/nbs_bench_kit_e2e.sh

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `fdd7d9529` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/kit-diag.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225414Z_bench_fdd7d95`
