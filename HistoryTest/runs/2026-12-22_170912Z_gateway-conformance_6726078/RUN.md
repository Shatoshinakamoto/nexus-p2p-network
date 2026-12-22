# 2026-12-22_170912Z_gateway-conformance_6726078 — Shared API test cases on both gateways after the node address change

- **Date (UTC) / duration:** 2026-12-22T17:09:12Z / 18.7 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** 6726078cc4536035028c840fc646bfdfa863a0ad / not recorded
- **Area / components under test:** gateway-conformance (integration test)
- **Machine:** cloud container

## What was tested and why

The 129 shared API cases (P2P-AI-Gateways/conformance) on the Go and the TypeScript gateway, because both changed how they call registered nodes.

## How it was run

conformance/run.py builds both gateways and starts them with a mock model server on this machine.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 2, skipped 0 (packages); exit code 1; duration 18.7 s.

## Failures and analysis

TypeScript gateway: quota.exceeded and usage.own. The key of these cases has a monthly cap that the second request would exceed. The Go gateway refuses it because it estimates the request first; the TypeScript gateway only refuses once the cap is used up. The same two cases fail on commit 95d455b80, before this change (checked in a separate checkout on the same day), since the cap in the cases was lowered in 2776ed4fa (#730). Not a fault of this change; an open difference between the gateways.

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

python3 P2P-AI-Gateways/conformance/run.py --gateway go,dts

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_170912Z_gateway-conformance_6726078`
