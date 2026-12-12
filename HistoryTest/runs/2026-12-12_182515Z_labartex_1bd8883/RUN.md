# 2026-12-12_182515Z_labartex_1bd8883 — labartex, lab and sandbox unit tests after the bring-up fixes (Windows)

- **Date (UTC) / duration:** 2026-12-12T18:25:15Z / 6.4 s
- **Requested by / task or thread:** ADR-063 increment 2 PC verification
- **Commit / branch / PR:** 1bd88838c7805c096c18ed5bf1cd79a623cdf77c / claude/artex-engine-179707757131193
- **Area / components under test:** labartex (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 3, skipped 0 (tests); exit code 1; duration 6.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `1bd88838c780` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_182515Z_labartex_1bd8883`
