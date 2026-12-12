# 2026-12-12_134251Z_lab-toolbox-scan_ca484ba — toolbox dependency scans: pip-audit (Python lock) and govulncheck (gosec, gitleaks)

- **Date (UTC) / duration:** 2026-12-12T13:42:51Z / 9.2 s
- **Requested by / task or thread:** tool-integrations thread (B1)
- **Commit / branch / PR:** ca484ba93f8c28b0456f7cb4b09e0e5b117f3eb3 / claude/project-thread-iq0mie
- **Area / components under test:** lab-toolbox-scan (scan test)
- **Machine:** cloud container

## What was tested and why

CVE checks required by CLAUDE.md section 2 for every dependency the toolbox image adds.

## How it was run

pip-audit 2.x against PyPI/OSV with --require-hashes; govulncheck v1.11.0 -mode=binary on gosec and gitleaks built from deploy/lab/gotools with Go 1.27.5 exactly as the Dockerfile does.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 9.2 s.

## Failures and analysis

pip-audit reports 6 advisories: mcp 1.29.0 (5, fixed in 1.30.0) and wcmatch 8.5.2 (1, fixed in 11.2); semgrep 1.189.0 pins mcp==1.29.0 and needs wcmatch~=8.3, so they stay as accepted risk (docs/SECURITY-LOG.md 2026-12-12). govulncheck: no vulnerabilities in either Go tool.

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

sh <this run's command.txt script> (needs pip-audit, govulncheck v1.11.0, Go 1.27.5 toolchain)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134251Z_lab-toolbox-scan_ca484ba`
