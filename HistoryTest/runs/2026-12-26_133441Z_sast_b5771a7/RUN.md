# 2026-12-26_133441Z_sast_b5771a7 — Code scan before the review of one new finding: the gate stops

- **Date (UTC) / duration:** 2026-12-26T13:34:41Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults
- **Commit / branch / PR:** b5771a7dc / claude/project-thread-asvsel
- **Area / components under test:** sast (scan test)
- **Machine:** cloud container

## What was tested and why

The CI job sast on the fixes.

## How it was run

gosec per Go module for Linux, Windows and macOS, Bandit, Semgrep p/default, then scripts/sast_gate.py check, as in the workflow.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

222 high-severity findings, 1 of them not in the baseline: gosec G703 in P2P-AI-Nodes/Go/internal/lab/lab.go.

passed 0, failed 1, skipped not counted.

## Failures and analysis

The finding is the check that refuses a missing scan target: os.Lstat on the folder that the person names on the command line. Reviewed and entered in the baseline with its reason (docs/files/sast-baseline.md). The next run is the repeat.

## Verdict: fail

No reason recorded.

## How to reproduce

Check out commit `b5771a7dc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/sast.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_133441Z_sast_b5771a7`
