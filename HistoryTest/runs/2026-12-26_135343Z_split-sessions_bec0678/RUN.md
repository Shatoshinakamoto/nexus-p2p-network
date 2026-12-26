# 2026-12-26_135343Z_split-sessions_bec0678 — Split session end to end, three stages plus a spare, f16 activations: 18 of 18

- **Date (UTC) / duration:** 2026-12-26T13:53:43Z / not recorded
- **Requested by / task or thread:** finish-distributed-runtime-rows
- **Commit / branch / PR:** bec06785ce6f7147600491f4a11ee993aa1c4d7b / not recorded
- **Area / components under test:** split-sessions (e2e test)
- **Machine:** cloud container

## What was tested and why

Real gateway, p2pshard, head and workers on one machine, CPU, plans signed by the gateway, mTLS between the stages. Adds: a middle stage, a redundant sample on the spare, kill and resume of the head, move of a running answer to the spare.

## How it was run

scripts/split_session_e2e.py --split 8 --second-split 16 --activation-codec f16

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 18, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

18 of 18

## How to reproduce

docs/commands/split-session-e2e.md, three-stage example

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/e2e3b/gateway.log`: log of the run
- `logs/e2e3b/head-killed.log`: log of the run
- `logs/e2e3b/head-moved.log`: log of the run
- `logs/e2e3b/head-resumed.log`: log of the run
- `logs/e2e3b/head-whole.log`: log of the run
- `logs/e2e3b/middle.log`: log of the run
- `logs/e2e3b/p2pshard.log`: log of the run
- `logs/e2e3b/results.json`: log of the run
- `logs/e2e3b/spare.log`: log of the run
- `logs/e2e3b/tail.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 4 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135343Z_split-sessions_bec0678`
