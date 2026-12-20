# 2026-12-20_224839Z_toolkits_d7acb37 — Parity gate think-block strip + registry VRAM recheck

- **Date (UTC) / duration:** 2026-12-20T22:48:39Z / 8.9 s
- **Requested by / task or thread:** Claude Opus 4.8
- **Commit / branch / PR:** d7acb3702 / PR #752
- **Area / components under test:** toolkits (unit test)
- **Machine:** cloud container

## What was tested and why

nexus_parity_gate.py --think off leading-think-block strip and WMIArgs Enum->Driver->Class VRAM mapping

## How it was run

python3 -I scripts/test_nexus_parity_gate.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 31, failed 0, skipped 0 (tests); exit code 0; duration 8.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d7acb3702` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_224839Z_toolkits_d7acb37`
