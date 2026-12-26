# 2026-12-26_203015Z_sast_8388b18 — Static scan of the long text branch

- **Date (UTC) / duration:** 2026-12-26T20:30:15Z / not recorded
- **Requested by / task or thread:** roadmap-audit
- **Commit / branch / PR:** 8388b18feae69c8c7f58c6a0fc503b4e0e80fbe7 / claude/network-files-test-windows-1798315852
- **Area / components under test:** sast (scan test)
- **Machine:** cloud container

## What was tested and why

gosec, bandit and semgrep with the reviewed baseline, as in the SAST job.

## How it was run

Linux cloud container.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

4 of 4 scan results as expected, no new finding.

passed 4, failed 0, skipped not counted.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

scripts/sast_gate.py as in ci-cd.yml

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/sast2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_203015Z_sast_8388b18`
