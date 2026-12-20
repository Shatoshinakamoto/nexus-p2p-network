# 2026-12-20_223818Z_toolkits_d645274 — NR-8 parity gate --think flag: Python gate tests

- **Date (UTC) / duration:** 2026-12-20T22:38:18Z / 8.3 s
- **Requested by / task or thread:** thread: audit-and-finish-roadmaps (NR-7/NR-8 cloud fixes)
- **Commit / branch / PR:** d6452742c551acf4f214d6165e75b251f95b1d4e / claude/net-nr7-nr8-dual-engine-1797806124
- **Area / components under test:** toolkits (unit test)
- **Machine:** cloud container

## What was tested and why

Verify nexus_parity_gate.py run --think {auto,off,on} sends the think flag identically to both engines (auto omits it; off->false; on->true) so a thinking model is graded on its answer, and all existing gate behaviour is unchanged.

## How it was run

python3 -I scripts/test_nexus_parity_gate.py (29 unittest cases incl. 3 new --think tests) in the repo root.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 29, failed 0, skipped 0 (tests); exit code 0; duration 8.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d6452742c551` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_223818Z_toolkits_d645274`
