# 2026-12-12_134850Z_lab-toolbox-scan_25eb672 — toolbox dependency scans after the rardecode fix: pip-audit (Python lock) and govulncheck (gosec, gitleaks)

- **Date (UTC) / duration:** 2026-12-12T13:48:50Z / 5.0 s
- **Requested by / task or thread:** tool-integrations thread (B1)
- **Commit / branch / PR:** 25eb672347668fae5f730a23d5e164ac236b81f7 / claude/project-thread-iq0mie
- **Area / components under test:** lab-toolbox-scan (scan test)
- **Machine:** cloud container

## What was tested and why

CVE checks required by CLAUDE.md section 2 for every dependency the toolbox image adds, re-run after raising rardecode/v2 to v2.2.0 (GO-2025-4020).

## How it was run

pip-audit against PyPI/OSV with --require-hashes; govulncheck v1.11.0 -mode=binary on gosec and gitleaks built from deploy/lab/gotools with Go 1.27.5 exactly as the Dockerfile does.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 5.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `25eb67234766` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134850Z_lab-toolbox-scan_25eb672`
