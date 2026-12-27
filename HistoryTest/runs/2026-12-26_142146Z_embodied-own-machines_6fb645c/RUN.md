# 2026-12-26_142146Z_embodied-own-machines_6fb645c — Remote hands only for the owner's own machines (ENW-37)

- **Date (UTC) / duration:** 2026-12-26T14:21:46Z / 75.4 s
- **Requested by / task or thread:** Build embodied AI network in P2P-AI thread
- **Commit / branch / PR:** 6fb645cb0c1b51013fff0c545219c1ac678fed59 / not recorded
- **Area / components under test:** embodied-own-machines (e2e test)
- **Machine:** cloud container

## What was tested and why

serve with a device list admits a task of a listed machine and refuses a stranger and a removed machine; signals between machines (ENW-26) as before.

## How it was run

artifacts/enw37.sh: Go tests with the race detector, vet for Linux and Windows, then the real p2pnode, p2phands and gateway programs on one computer. The executor is the dry one; no desktop is used.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 36, failed 0, skipped 0 (tests); exit code 0; duration 75.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts/embodied_signals_smoke.sh

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/enw37.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_142146Z_embodied-own-machines_6fb645c`
