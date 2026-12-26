# 2026-12-26_145906Z_gateway_97d632b — Gateway full suite with the race detector after the read deadline fix

- **Date (UTC) / duration:** 2026-12-26T14:59:06Z / 304.0 s
- **Requested by / task or thread:** Finish network distributed runtime rows
- **Commit / branch / PR:** 97d632bdc178f83429c1ff73c4a6cf65a226f693 / 823
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

The whole Go gateway; new test TestRefusedRequestKeepsLaterRequestsAlive (it fails with status 503 without the fix)

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 29, failed 0, skipped 5 (packages); exit code 0; duration 304.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go; go test -race ./...

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_145906Z_gateway_97d632b`
