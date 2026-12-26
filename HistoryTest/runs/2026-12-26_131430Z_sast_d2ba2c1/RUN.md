# 2026-12-26_131430Z_sast_d2ba2c1 — SAST gate after pull request 812 came in from main (pull request 773), with the workflow's own steps

- **Date (UTC) / duration:** 2026-12-26T13:14:30Z / 340.0 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** d2ba2c173 / claude/net-windows-gateway-files-1797948600
- **Area / components under test:** sast (scan test)
- **Machine:** cloud container

## What was tested and why

Whether main's new code together with this change brings unreviewed high-severity findings.

## How it was run

sast_like_ci.py (attached to 2026-12-26_125300Z_sast_271869e) runs the scan step and the gate step of .github/workflows/ci-cd.yml unchanged in a clean checkout: gosec v2.31.0 for Linux, Windows and macOS, Bandit 1.9.4, Semgrep 1.184.0. Then the gate has to stop for three wrong inputs.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

228 high-severity findings, 228 in the reviewed list, 0 new, no package with errors. 4 of 4 steps ended as expected.

passed 4, failed 0, skipped 0; duration 340.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

python3 sast_like_ci.py <clean checkout> <GOPATH with bin/gosec> <folder with bandit and semgrep>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/sast-now2.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_131430Z_sast_d2ba2c1`
