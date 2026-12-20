# 2026-12-20_221627Z_gateway_39d85fe — Split-brain reconcile (P06/E12) unit tests

- **Date (UTC) / duration:** 2026-12-20T22:16:27Z / 35.8 s
- **Requested by / task or thread:** audit-and-finish-all-roadmaps thread
- **Commit / branch / PR:** 39d85fe7ceb60ce6d2dc21d61d50027edfe26995 / claude/net-split-brain-reconcile-1797804672
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Verify split-brain reconcile: union of disjoint ids, heal-by-newer-seq, agreed kept once, same-seq-different-content conflict, public-key-mismatch conflict, malformed drop, within-view dedupe, deterministic sorted order, oversized-view fail-closed, SideOf, keyless merge (audit P06/E12 Split-Brain-Recovery/Reconcile, both MISSING).

## How it was run

go test -race under GOTOOLCHAIN=go1.27.5 (CI go-version 1.27.x) in P2P-AI-Gateways/Go, running the 11 split_brain_reconcile tests.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 35.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `39d85fe7ceb6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_221627Z_gateway_39d85fe`
