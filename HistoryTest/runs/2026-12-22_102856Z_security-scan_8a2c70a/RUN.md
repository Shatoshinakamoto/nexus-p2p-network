# 2026-12-22_102856Z_security-scan_8a2c70a — Secret scan and SAST gate replay after reviewed entries

- **Date (UTC) / duration:** 2026-12-22T10:28:56Z / 312.6 s
- **Requested by / task or thread:** Audit and finish all roadmaps thread
- **Commit / branch / PR:** 8a2c70a95866a92fbaea90e6154fb9fc748b6c84 / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

The CI jobs secret-scan (gitleaks over every commit) and sast (Bandit 1.9.4, gosec 2.30.0, Semgrep 1.184.0, then scripts/sast_gate.py) replayed on the branch with the new baseline entry and ignore fingerprints.

## How it was run

One script runs the same commands as .github/workflows/ci-cd.yml and exits non-zero when either job would fail.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 312.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Install the pinned scanners (scripts/ci-install-scanners.sh, go install gosec v2.30.0, pip bandit 1.9.4 semgrep 1.184.0) and run the commands of the two CI jobs.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_102856Z_security-scan_8a2c70a`
