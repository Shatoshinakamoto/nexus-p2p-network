# 2026-12-26_141050Z_security-scan_03850ed — Audit plans: SAST gate, secrets, known vulnerabilities

- **Date (UTC) / duration:** 2026-12-26T14:10:50Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 03850ed9d0946cf0923b8e32c747f9b933e940d2 / claude/project-thread-8ifzon
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

New code of the audit planner, route and lab.

## How it was run

Bandit 1.9.4, gosec 2.31.0 (three modules, three systems), Semgrep 1.184.0 p/default, scripts/sast_gate.py; gitleaks 8.28.0 over the new commits; govulncheck 1.9.0 on gateway and node.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Gate: 221 high-severity findings, all in the baseline, 0 new. A first pass found one new one (gosec G703, lab/profile.go), repaired with os.OpenInRoot. gitleaks: none. govulncheck: no vulnerabilities.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `03850ed9d094` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gate.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141050Z_security-scan_03850ed`
