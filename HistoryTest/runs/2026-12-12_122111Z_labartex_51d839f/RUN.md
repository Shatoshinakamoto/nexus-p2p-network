# 2026-12-12_122111Z_labartex_51d839f — ARTEX engine increment 1: labartex bridge + sandbox mode plumbing

- **Date (UTC) / duration:** 2026-12-12T12:21:11Z / 13.2 s
- **Requested by / task or thread:** offline-security-lab thread
- **Commit / branch / PR:** 51d839fae5a985c95a080ec58aaeb6abb0e27a98 / claude/artex-engine-179707757131193
- **Area / components under test:** labartex (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests for the broker->OpenAI loopback bridge (internal/labartex) and the artex run-mode plumbing in internal/sandbox (Info advert artex_mode, runLab P2P_LAB_ARTEX_MODE injection/clearing). ARTEX itself is not exercised (not yet runnable); e2e is a later increment.

## How it was run

go test ./internal/labartex/ ./internal/sandbox/ on the committed tree (clean), from P2P-AI-Nodes/Go.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (packages); exit code 0; duration 13.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `51d839fae5a9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_122111Z_labartex_51d839f`
