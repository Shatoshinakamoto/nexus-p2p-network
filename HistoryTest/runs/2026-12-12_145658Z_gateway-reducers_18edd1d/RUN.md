# 2026-12-12_145658Z_gateway-reducers_18edd1d — Tool-output reducers: unit, agent-run and corpus gate tests

- **Date (UTC) / duration:** 2026-12-12T14:56:58Z / 2.1 s
- **Requested by / task or thread:** tool-integrations thread, build batch B3
- **Commit / branch / PR:** 18edd1da5081d535d194af1e8a2617196fc605ce / PR 725 (claude/project-thread-iq0mie)
- **Area / components under test:** gateway-reducers (eval test)
- **Machine:** cloud container

## What was tested and why

Keep-or-drop gate of B3: on 17 fixtures of real tool output (go test, pytest, unittest, cargo, node:test, make+gcc, git status, grep, a log program) every hand-labelled failure line must survive, the fail-safe must not trip, no tool message may grow, and the model-visible messages must need at least 20% fewer tokens (gateway bytes/4 estimate). Also the setting, tool/argv selection, fail-safe with a faulty reducer, go test/git status/dedup rules and a whole agent run.

## How it was run

go test ./internal/gateway/ -run 'TestToolReducer|TestToolReduceKind|TestReduce|TestDedupLeavesDataWhole|TestAgentRunReducesToolOutput' -count=1 -v with P2P_REDUCER_REPORT set, so the corpus test writes before/after messages for the o200k_base count (next run).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 2.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && P2P_REDUCER_REPORT=/tmp/reducer-report go test ./internal/gateway/ -run 'TestToolReducer|TestToolReduceKind|TestReduce|TestDedupLeavesDataWhole|TestAgentRunReducesToolOutput' -count=1 -v

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_145658Z_gateway-reducers_18edd1d`
