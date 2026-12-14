# 2026-12-12_141707Z_gateway-dialects_8bb311c — Gateway dialect conformance with the official anthropic 2.20.0 and openai 3.68.0 Python SDKs

- **Date (UTC) / duration:** 2026-12-12T14:17:07Z / 5.3 s
- **Requested by / task or thread:** tool-integrations thread (B2)
- **Commit / branch / PR:** 8bb311c133b7945261c7dfa683876fa8ea7fa0d3 / claude/project-thread-iq0mie
- **Area / components under test:** gateway-dialects (integration test)
- **Machine:** cloud container

## What was tested and why

Whether the vendors' own SDKs accept the gateway's Anthropic Messages and OpenAI Responses answers and streams: text, usage, tool use and results, streaming text and tool calls, reasoning, count_tokens, dropped server tools, refused content, error types (25 checks).

## How it was run

TestDialectsWithOfficialSDKs starts two in-process gateways on 127.0.0.1 (mock node; reasoning node) and runs testdata/dialects/sdk_check.py with a scratch venv holding anthropic 2.20.0 and openai 3.68.0 (pip install anthropic openai on 2026-12-12).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 5.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8bb311c133b7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_141707Z_gateway-dialects_8bb311c`
