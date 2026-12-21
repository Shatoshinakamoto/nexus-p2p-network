# 2026-12-21_095245Z_gateway_0cf5e6b — NR-9 real cached_tokens on Responses dialect

- **Date (UTC) / duration:** 2026-12-21T09:52:45Z / 1.5 s
- **Requested by / task or thread:** Claude
- **Commit / branch / PR:** 0cf5e6be8 / claude/net-cached-tokens
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Gateway reports the node's real prompt_cache_hit_tokens as Responses usage.input_tokens_details.cached_tokens (was hard-coded 0); value range-checked and clamped to prompt tokens; 0 when the backend sends no field.

## How it was run

go test under go1.27.5: the NR-9 cache tests plus TestResponsesText regression.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (packages); exit code 0; duration 1.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && GOTOOLCHAIN=go1.27.5 GOFLAGS=-mod=mod go test ./internal/gateway/ -run 'TestResponsesCachedTokensEndToEnd|TestCachedPromptTokensClamp|TestResponsesText' -count=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_095245Z_gateway_0cf5e6b`
