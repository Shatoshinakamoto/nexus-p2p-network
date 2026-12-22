# 2026-12-22_084418Z_node_1a7a5fb — Go reader for distillation ledger records (DST-10a)

- **Date (UTC) / duration:** 2026-12-22T08:44:18Z / 7.0 s
- **Requested by / task or thread:** Claude
- **Commit / branch / PR:** 1a7a5fb659d736dd9d6aa1441b1cee1b66553b9b / not recorded
- **Area / components under test:** node (unit test)
- **Machine:** cloud container

## What was tested and why

sharepkg: records signed by the Rust nexus-distil verify in Go; edited, replayed, downgraded and rule-breaking records are refused

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 7.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1a7a5fb659d7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_084418Z_node_1a7a5fb`
