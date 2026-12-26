# 2026-12-26_135543Z_ci-secret-scan_bced16d — The secret scan judges the change under test and warns about other branches

- **Date (UTC) / duration:** 2026-12-26T13:55:43Z / 111.0 s
- **Requested by / task or thread:** roadmap-audit thread, pull request 773
- **Commit / branch / PR:** bced16dca38ee523b9ca0c3aa0f58796310bef8d / not recorded
- **Area / components under test:** ci-secret-scan (scan test)
- **Machine:** cloud container

## What was tested and why

The job secret-scan was red on a pull request that holds none of the findings: gitleaks read every branch. Checked: the new first scan passes on this change with its whole history, the new second scan reads the other branches, finds the same 21 places and only warns, and the workflow check refuses a scan that reads less or judges more.

## How it was run

The two run steps were taken from ci-cd.yml of this commit and run with bash -e -o pipefail, as GitHub does, in a clone with every branch fetched; gitleaks 8.30.1, the pinned release. Then scripts/test_ci_concurrency.py.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Scan 1: 2,367 commits, 782 MB, 84 s, no leaks, exit 0. Scan 2: 115 MB, 16 s, 21 findings, the warning line, exit 0. Unit tests: 18 of 18.

passed 20, failed 0, skipped 0; duration 111.0 s.

## Failures and analysis

None. The 21 places are test files on three unfinished branches of other work: public keys and test keys in fields named like a key. Their own pull requests have to review them.

## Verdict: pass

Both scans behave as described and the check notices six wrong forms.

## How to reproduce

Fetch every branch, install gitleaks with scripts/ci-install-scanners.sh and run the commands in command.txt at the root of the repository.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/scans.log`: log of the run
- `logs/unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135543Z_ci-secret-scan_bced16d`
