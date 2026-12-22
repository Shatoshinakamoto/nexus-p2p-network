# 2026-12-22_143942Z_security-scan_a80eedd — All dependency lock files against npm audit, OSV and the CISA catalog of exploited faults

- **Date (UTC) / duration:** 2026-12-22T14:39:42Z / 20.0 s
- **Requested by / task or thread:** Audit and finish all roadmaps: Vite security update
- **Commit / branch / PR:** a80eedd107b5a5d0560981c377f0895fa3f32fca / claude/net-vite-kev-1797949687
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Every dependency lock file of this repository (HistoryTest left out) after the Vite update: the new CI step for npm locks, an OSV scan of all locks, and a comparison of every CVE found with the CISA catalog of known exploited vulnerabilities (version 2026.12.18).

## How it was run

projects/input/lock_scan.sh. osv-scanner 2.8.1 matches against a downloaded database, so no package list is sent out.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

npm locks: 16 checked, no critical advisory. No CVE in any lock file is in the CISA catalog. Advisories that remain are listed per file; they are either accepted earlier (Codex crates, zod 3, the lab toolbox's mcp and wcmatch) or named in the security log entry of 2026-12-22.

passed 16, failed 0, skipped not counted; exit code 0; duration 20.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

scanrun/lock_scan.sh <database folder> <catalog json>, with osv-scanner on the PATH; the catalog is https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/ci_step.py`: test project as it was given to the test
- `projects/input/findings.py`: test project as it was given to the test
- `projects/input/lock_scan.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_143942Z_security-scan_a80eedd`
