# 2026-12-26_163020Z_shared-api-windows_ad3b94a — Shared API cases against both gateways on Windows

- **Date (UTC) / duration:** 2026-12-26T16:30:20Z / not recorded
- **Requested by / task or thread:** PC pass 2026-12-26
- **Commit / branch / PR:** ad3b94ace / not recorded
- **Area / components under test:** shared-api-windows (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

129 cases against the Go gateway and 129 against the decentralized one.

## How it was run

Windows 11; three runs of the decentralized gateway.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Go 129 of 129; decentralized 127 of 129 in every run (quota.exceeded, usage.own).

passed 256, failed 2, skipped 0.

## Failures and analysis

The monthly cap of the decentralized gateway, repaired in the same pull request (129 of 129 in 2026-12-26_133427Z_ci-replay_e2a4b95).

## Verdict: partial

Two cases failed on this older commit.

## How to reproduce

python P2P-AI-Gateways/conformance/run.py --gateway go,dts at commit ad3b94ace

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/enw7-api.txt`: log of the run
- `logs/enw7-dts-1.txt`: log of the run
- `logs/enw7-dts-2.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_163020Z_shared-api-windows_ad3b94a`
