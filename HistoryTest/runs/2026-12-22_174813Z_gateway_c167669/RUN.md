# 2026-12-22_174813Z_gateway_c167669 — TypeScript gateways: broken requests and all other tests

- **Date (UTC) / duration:** 2026-12-22T17:48:13Z / 37.6 s
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** c16766913 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Both suites of the TypeScript gateways, with six new tests: request paths that are not one are refused with 400 (404 on the node port and its loopback proxy), a handler that throws answers 500 for that request only, and a client that breaks off in the middle of a chat request stops nothing.

## How it was run

npm test in decentralized/gateway-core and decentralized/gateway (type check, then node --test), loopback only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

gateway-core 75 passed, gateway 89 passed, 0 failed.

passed 164, failed 0, skipped 0; exit code 0; duration 37.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node decentralized/run.mjs setup && node decentralized/run.mjs test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_174813Z_gateway_c167669`
