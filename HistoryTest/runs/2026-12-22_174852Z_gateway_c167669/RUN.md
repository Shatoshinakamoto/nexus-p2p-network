# 2026-12-22_174852Z_gateway_c167669 — Decentralized gateway: the started program before and after the fix for broken requests

- **Date (UTC) / duration:** 2026-12-22T17:48:52Z / 2.4 s
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** c16766913 / not recorded
- **Area / components under test:** gateway (e2e test)
- **Machine:** cloud container

## What was tested and why

Each of the two requests that ended the gateway process without a key is sent to the real started program with projects on: built from the parent commit (must end) and from this commit (must go on serving /health).

## How it was run

started.mjs (kept in artifacts/) starts dist/src/main.js on a free loopback port with a random admin key, sends the request and asks /health.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Before: the process ended with code 1 after either request. After: 400 for the broken path, the cut connection is dropped, and the gateway goes on serving.

passed 4, failed 0, skipped 0; exit code 0; duration 2.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node started.mjs after decentralized/gateway/dist/src/main.js alive

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/started.mjs`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_174852Z_gateway_c167669`
