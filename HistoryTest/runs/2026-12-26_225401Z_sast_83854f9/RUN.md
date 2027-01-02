# 2026-12-26_225401Z_sast_83854f9 — SAST gate and vulnerability scan before the pull request

- **Date (UTC) / duration:** 2026-12-26T22:54:01Z / not recorded
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** 83854f9ed / not recorded
- **Area / components under test:** sast (scan test)
- **Machine:** cloud container

## What was tested and why

bandit 1.9.4, gosec 2.31.0 (three systems), semgrep 1.184.0 and scripts/sast_gate.py: 232 high findings, all in the baseline, 0 new. govulncheck 1.9.0: no vulnerabilities in the three modules. An earlier pass found two new gosec findings; both were annotated (commit fdd7d9529).

## How it was run

the commands of the sast job of ci-cd.yml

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
- `logs/sast.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225401Z_sast_83854f9`
