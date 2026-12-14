# 2026-12-12_154630Z_gateway-agent-clis_64761af — Real Claude Code and Codex CLI, configured by the desktop core, answer through a test gateway (re-run with variables set

- **Date (UTC) / duration:** 2026-12-12T15:46:30Z / 2.5 s
- **Requested by / task or thread:** tool-integrations thread, build batch B4
- **Commit / branch / PR:** 64761af9e97696c5ba2b51ecdd91f5659102d998 / PR 725 (claude/project-thread-iq0mie)
- **Area / components under test:** gateway-agent-clis (e2e test)
- **Machine:** cloud container

## What was tested and why

End-to-end check of the Coding agents page's files: the desktop core example agents_config writes the Claude Code --settings file, the Codex profile, the launchers and the owner-only key file; then the real Claude Code 2.1.346 (POST /v1/messages) and Codex CLI 0.177.3 (POST /v1/responses) run through those launchers against a test gateway with a mock node and must print the node's answer, and the key must not appear in their output. Test-only tools, not shipped. Replaces the run 2026-12-12_154614Z_gateway-agent-clis_64761af, which skipped (marked invalid).

## How it was run

TestAgentCLIsThroughGateway with P2P_AGENT_CLI_BIN (npm @anthropic-ai/claude-code 2.1.346 and @openai/codex 0.177.3 under /tmp/agentclis) and P2P_AGENT_CONFIG_BIN (P2P-AI-Desktop/core/target/debug/examples/agents_config, built by the desktop-core run of the same commit) exported in the recorder's environment. The CLIs run with a minimal environment (PATH, HOME, TERM) so no vendor login is used. -v output shows PASS, not SKIP.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 2.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

npm install --prefix /tmp/agentclis @anthropic-ai/claude-code@2.1.346 @openai/codex@0.177.3; (cd P2P-AI-Desktop/core && cargo build --example agents_config); cd P2P-AI-Gateways/Go && P2P_AGENT_CLI_BIN=/tmp/agentclis/node_modules/.bin P2P_AGENT_CONFIG_BIN=$PWD/../../P2P-AI-Desktop/core/target/debug/examples/agents_config go test ./internal/gateway/ -run TestAgentCLIsThroughGateway -count=1 -v

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_154630Z_gateway-agent-clis_64761af`
