# 2026-12-12_154244Z_gateway_64761af — Go gateway full test suite with the B4 usage summary and tokens-saved ledger

- **Date (UTC) / duration:** 2026-12-12T15:42:44Z / 176.8 s
- **Requested by / task or thread:** tool-integrations thread, build batch B4
- **Commit / branch / PR:** 64761af9e97696c5ba2b51ecdd91f5659102d998 / PR 725 (claude/project-thread-iq0mie)
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

All gateway packages after adding GET /v1/admin/usage/summary, daily totals in the usage history and history file, the tokens-saved ledger and the agent-CLI e2e test (skipped here without its env vars): checks nothing else changed and the new tests pass.

## How it was run

go test ./... -count=1 in P2P-AI-Gateways/Go on the cloud container; P2P_AGENT_CLI_BIN is unset, so TestAgentCLIsThroughGateway skips here (it has its own run).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 6 (packages); exit code 0; duration 176.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go test ./... -count=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_154244Z_gateway_64761af`
