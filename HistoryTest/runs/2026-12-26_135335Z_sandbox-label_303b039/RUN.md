# 2026-12-26_135335Z_sandbox-label_303b039 — Windows job runner: a refused workspace label says which right is missing

- **Date (UTC) / duration:** 2026-12-26T13:53:35Z / 16.0 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** 303b039a6b4daf09b8958b682b122a024c5889e7 / not recorded
- **Area / components under test:** sandbox-label (unit test)
- **Machine:** cloud container

## What was tested and why

The check on the PC (2026-12-26) stopped with 'Access is denied' because a second drive gave the account only Modify. The error now says what is missing. Tests of the sandbox package, and the new test as a Windows program.

## How it was run

go vet for Linux and Windows, go test on Linux, the new test compiled for Windows and run under Wine. Wine is not Windows: the same test runs in the Windows job of CI.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 16.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

WINEPREFIX=<empty folder> bash artifacts/label.sh, from the root of the repository

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/label.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135335Z_sandbox-label_303b039`
