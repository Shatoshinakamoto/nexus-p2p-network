# 2026-12-21_034330Z_gateway_8be47e1 — A2A 1.0 server tests (TestA2A*) with -race

- **Date (UTC) / duration:** 2026-12-21T03:43:30Z / 36.3 s
- **Requested by / task or thread:** Evaluate A2A protocol support thread (A2A-1)
- **Commit / branch / PR:** 8be47e1cae10e5009613b7103b831ea7e0832011 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Opt-in A2A 1.0 facade over agent runs: off by default, config checks, RFC 8785 canonical JSON vectors, signed and pinned Agent Card, JSON-RPC end to end, hostile requests, INPUT_REQUIRED approval round trip, SSE streaming, HTTP+JSON binding.

## How it was run

cd P2P-AI-Gateways/Go && GOTOOLCHAIN=go1.27.5 go test -race -v -count=1 -run TestA2A ./internal/gateway/

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 36.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8be47e1cae10` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_034330Z_gateway_8be47e1`
