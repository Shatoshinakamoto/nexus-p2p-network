# 2026-12-22_120141Z_node-go_42c5c3b — Re-run of internal/lab without a gitleaks program on PATH (as in CI)

- **Date (UTC) / duration:** 2026-12-22T12:01:41Z / 9.4 s
- **Requested by / task or thread:** roadmap-audit thread (coordinator relay)
- **Commit / branch / PR:** 42c5c3b03fdcfee16afed0e397fe820015a2d580 / not recorded
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Only the package that failed in run 2026-12-22_115858Z_node-go_42c5c3b is run again, with race detection, in the conditions of the CI job (no gitleaks installed). Commit 42c5c3b03 (NBS-36 restored on current main).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 9.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `42c5c3b03fdc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/node-go-lab-rerun.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_120141Z_node-go_42c5c3b`
