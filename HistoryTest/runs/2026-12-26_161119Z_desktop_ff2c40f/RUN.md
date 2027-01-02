# 2026-12-26_161119Z_desktop_ff2c40f — Desktop commands with the real p2phost: shared pages and the limits file

- **Date (UTC) / duration:** 2026-12-26T16:11:19Z / 6.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ff2c40fb817ac7faec199590865e842de521b084 / claude/project-thread-teq3go, PR 815
- **Area / components under test:** desktop (integration test)
- **Machine:** cloud container

## What was tested and why

All tests of the app's Rust side, with the ones that start the real p2phost: lend, publish, the limits file, and a page of 5,000 blocks that is edited, synced, shared and left.

## How it was run

cargo test with a p2phost built from the same commit.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 6.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Build cmd/p2phost, then P2PHOST_TEST_PROGRAM=PATH cargo test -- --include-ignored in P2P-AI-Desktop/app/src-tauri

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_161119Z_desktop_ff2c40f`
