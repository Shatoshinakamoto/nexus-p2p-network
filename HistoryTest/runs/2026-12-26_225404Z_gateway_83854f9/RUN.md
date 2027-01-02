# 2026-12-26_225404Z_gateway_83854f9 — Script checks, config scan and secret scan before the pull request

- **Date (UTC) / duration:** 2026-12-26T22:54:04Z / not recorded
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** 83854f9ed / not recorded
- **Area / components under test:** gateway (scan test)
- **Machine:** cloud container

## What was tested and why

the script job steps (the licence mirror check fails only beside a nexus-engine checkout, and passes without one as in CI), trivy config, gitleaks on the branch commits. Not run: the two Compose stack jobs (no Docker here).

## How it was run

the commands of the scripts, security-scans and secret-scan jobs

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `83854f9ed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/scripts.log`: log of the run
- `logs/trivy.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225404Z_gateway_83854f9`
