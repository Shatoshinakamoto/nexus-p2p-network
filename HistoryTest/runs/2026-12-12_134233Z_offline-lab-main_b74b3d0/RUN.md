# 2026-12-12_134233Z_offline-lab-main_b74b3d0 — baseline: the new e2e checks against main before the fix (expected to fail)

- **Date (UTC) / duration:** 2026-12-12T13:42:33Z / 3.8 s
- **Requested by / task or thread:** tool-integrations thread (B1)
- **Commit / branch / PR:** b74b3d07 / main (test harness at ca484ba9)
- **Area / components under test:** offline-lab-main (e2e test)
- **Machine:** cloud container

## What was tested and why

Runs this branch's scripts/offline_lab_e2e.py against main b74b3d07 to show what the B1 change fixes: main has no catalog/plan modes and no tool plan, and its findings.json holds the planted secret (CWE-532).

## How it was run

git worktree of b74b3d07 with only scripts/offline_lab_e2e.py replaced by the ca484ba9 version; machine PATH (networked).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 3.8 s.

## Failures and analysis

Expected: p2plab catalog/plan missing; findings.json leaked the planted secret; no tool plan.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

git worktree add /tmp/mainwt b74b3d07 && cp scripts/offline_lab_e2e.py /tmp/mainwt/scripts/ && cd /tmp/mainwt && python3 -I scripts/offline_lab_e2e.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134233Z_offline-lab-main_b74b3d0`
