# 2026-12-12_135031Z_gateway_8768397 — PRC-C-01 and PRC-C-04: native TLS end to end on Windows

- **Date (UTC) / duration:** 2026-12-12T13:50:31Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8768397fd / not recorded
- **Area / components under test:** gateway (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Go gateway with native TLS and the Go node with CA file and certificate pins.

## How it was run

Real gateway.exe and p2pnode.exe on loopback, throw-away P-256 CA and certificates, mock Ollama behind the node. Each refused node's handshake was confirmed in the gateway log.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

13 passed, 0 failed. TLS 1.3 negotiated, 1.2 accepted, 1.1 refused, plain http not served, foreign CA refused. Nodes with a wrong CA, no CA and a wrong pin never attach (remote error: tls: bad certificate); the pinned node attaches and answers a chat. A renewed certificate is served without a restart and the node stays attached on its backup pin.

passed 13, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

All checks passed.

## How to reproduce

Check out commit `8768397fd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/tls_e2e.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/tls.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_135031Z_gateway_8768397`
