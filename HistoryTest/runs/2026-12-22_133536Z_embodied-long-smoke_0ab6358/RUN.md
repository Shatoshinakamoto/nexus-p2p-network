# 2026-12-22_133536Z_embodied-long-smoke_0ab6358 — ENW-PC-5 fix with the real programs: 100 s task, 25 s pause, silent requester, gateway restart, 60 s offer

- **Date (UTC) / duration:** 2026-12-22T13:35:36Z / 174.0 s
- **Requested by / task or thread:** embodied network thread (ENW-PC-5 fix)
- **Commit / branch / PR:** 0ab635818e27ae20b1806d6bfaf912cb5c5be387 / not recorded
- **Area / components under test:** embodied-long-smoke (e2e test)
- **Machine:** cloud container

## What was tested and why

The same faults the Windows PC check ENW-PC-5 found, reproduced with the built gateway and p2phands on one machine and no test clock: a task of 100 s whose steps are 20 s apart under a 10 s lease (longer than the gateway's 90 s idle limit, every gap twice the lease) must end done; a 25 s pause for the person must resume; a requester that goes silent during a pause must end the task with lease_lapsed long before the 120 s pause budget; after a gateway restart the provider must register again and run a task under its new id; a provider offered for 60 s must end by itself. Each provider is stopped with SIGTERM and must be gone from the body directory at once.

## How it was run

scripts/embodied_hands_long_smoke.sh builds both programs and starts a gateway on the loopback address with GATEWAY_EMBODIED_HANDS=on (plain HTTP on 127.0.0.1 only: INSECURE, DEV ONLY). All keys are random per run, live in a mktemp folder and are never printed; the transcript holds provider and task ids only. The dry executor is used, so nothing is done on the machine.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 174.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts/embodied_hands_long_smoke.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_133536Z_embodied-long-smoke_0ab6358`
