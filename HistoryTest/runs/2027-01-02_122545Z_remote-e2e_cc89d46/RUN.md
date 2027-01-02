# 2027-01-02_122545Z_remote-e2e_cc89d46 — SHP-N9 headless Chrome pairing and approval

- **Date (UTC) / duration:** 2027-01-02T12:25:45Z / 39.6 s
- **Requested by / task or thread:** SHP-N9
- **Commit / branch / PR:** cc89d466957292c3e251d0a0906cf211e816dff0 / claude/shp-n9
- **Area / components under test:** remote-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

Real browser against the gateway (scripted model) with the p2pai CLI as host, over http://localhost. Includes markup in tool arguments.

## How it was run

run.sh starts a throwaway Go test harness (attached, not committed) and e2e.py (Playwright + Chrome).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 39.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Copy the scratch test into P2P-AI-Gateways/Go/internal/gateway/ as zz_remote_e2e_scratch_test.go, build p2pai to /tmp/n9e2e/p2pai, run run.sh.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/e2e.py`: other evidence
- `artifacts/phone.png`: other evidence
- `artifacts/run.sh`: other evidence
- `artifacts/zz_remote_e2e_scratch_test.go.txt`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_122545Z_remote-e2e_cc89d46`
