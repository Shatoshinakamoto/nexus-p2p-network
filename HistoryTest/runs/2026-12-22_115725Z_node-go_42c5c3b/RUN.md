# 2026-12-22_115725Z_node-go_42c5c3b — Restored NBS-36 code: sharepkg, benchprov and p2pbench tests, Windows vet

- **Date (UTC) / duration:** 2026-12-22T11:57:25Z / 29.3 s
- **Requested by / task or thread:** roadmap-audit thread (coordinator relay)
- **Commit / branch / PR:** 42c5c3b03fdcfee16afed0e397fe820015a2d580 / not recorded
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

After the squash of #761 removed NBS-36 by mistake, the code was restored on top of current main (commit 42c5c3b03). This runs the three packages the restore touches, on Linux, and go vet for Windows on the same packages.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (packages); exit code 0; duration 29.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `42c5c3b03fdc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/nbs36-restore-check.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_115725Z_node-go_42c5c3b`
