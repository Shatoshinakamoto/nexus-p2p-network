# 2026-12-26_143622Z_fleet-file_112b6c5 — Device list file: owner-only on Windows, older copies refused

- **Date (UTC) / duration:** 2026-12-26T14:36:22Z / 54.4 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** 112b6c53c3b427f0ac54cd499854b1c809f5de6e / not recorded
- **Area / components under test:** fleet-file (integration test)
- **Machine:** cloud container

## What was tested and why

The PC check found that the list took over its folder's rights on Windows.

## How it was run

artifacts/fleetfile.sh: tests on Linux with the race detector, vet for both systems, the Windows tests under Wine (not Windows), and the real programs. TestLogFileIsClosedToOtherAccounts is left out under Wine, which does not close an existing file; GitHub's windows-latest job runs it.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 72, failed 0, skipped 1 (tests); exit code 0; duration 54.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

WINEPREFIX=<folder> bash artifacts/fleetfile.sh from the root

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/fleetfile.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143622Z_fleet-file_112b6c5`
