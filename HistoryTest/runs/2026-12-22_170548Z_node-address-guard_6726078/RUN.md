# 2026-12-22_170548Z_node-address-guard_6726078 — Gateways and nodes judge the address of every connection; uploads leave no copies

- **Date (UTC) / duration:** 2026-12-22T17:05:48Z / 163.4 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** 6726078cc4536035028c840fc646bfdfa863a0ad / not recorded
- **Area / components under test:** node-address-guard (unit test)
- **Machine:** cloud container

## What was tested and why

The two security fixes of 2026-12-22 (docs/SECURITY-LOG.md): the address of a node that registers over HTTP is judged on every connection (Go and TypeScript gateway), and temporary copies of uploads are always removed (Go gateway). Also the shared address rule in the Go node (relays, rendezvous services, STUN servers, discovered gateways, web witness).

## How it was run

Whole gateway package in four parts (scripts/go_test_parts.py), the other packages of the gateway module, the whole Go node module, and the four TypeScript packages, on Linux in the cloud. Servers of the tests listen on this machine only; no test needs the internet.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 60, failed 0, skipped 14 (packages); exit code 0; duration 163.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 scripts/go_test_parts.py; go test ./... in P2P-AI-Gateways/Go and P2P-AI-Nodes/Go; npm test in decentralized/protocol, gateway-core, gateway and directory

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_170548Z_node-address-guard_6726078`
