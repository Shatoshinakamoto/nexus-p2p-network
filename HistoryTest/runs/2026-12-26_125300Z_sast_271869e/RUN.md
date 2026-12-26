# 2026-12-26_125300Z_sast_271869e — SAST gate on pull request 773 (gateway stop, paid jobs, queue files), with the workflow's own steps

- **Date (UTC) / duration:** 2026-12-26T12:53:00Z / 332.0 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 271869ed1 / claude/net-windows-gateway-files-1797948600
- **Area / components under test:** sast (scan test)
- **Machine:** cloud container

## What was tested and why

Whether the change brings unreviewed high-severity findings. gosec follows data through the calls of a package, so new calls can make it report old code: the reviewed list has five new entries for that, and one entry less.

## How it was run

sast_like_ci.py (attached, by the thread that wrote the job) reads the scan step and the gate step from .github/workflows/ci-cd.yml and runs them unchanged in a clean checkout of this commit, with gosec v2.31.0 (built with Go 1.27.5) for Linux, Windows and macOS, Bandit 1.9.4 and Semgrep 1.184.0. Then the gate must stop three times: one report missing, an empty list of systems, and a report that says some code was not read.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

228 high findings, 228 in the reviewed list, 0 new, no entry of the list without its finding: PASS. The three wrong inputs stop the gate. 4 of 4 as expected.

passed 4, failed 0, skipped not counted; duration 332.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

python3 sast_like_ci.py <clean checkout> <GOPATH with bin/gosec> <folder with bandit and semgrep>

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/sast_like_ci.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/sast-now.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_125300Z_sast_271869e`
