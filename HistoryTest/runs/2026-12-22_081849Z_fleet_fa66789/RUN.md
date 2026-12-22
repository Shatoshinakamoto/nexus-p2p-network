# 2026-12-22_081849Z_fleet_fa66789 — SHP-N1 node signer, SHP-N2 gateway dial allow-list: CI replay of both Go modules

- **Date (UTC) / duration:** 2026-12-22T08:18:49Z / 365.5 s
- **Requested by / task or thread:** SHP-N1/SHP-N2 gap closure
- **Commit / branch / PR:** fa667893f8ee62adab23c505551dea72c7bcd1c9 / not recorded
- **Area / components under test:** fleet (unit test)
- **Machine:** cloud container

## What was tested and why

p2pnode --fleet-op, the shared fleet rules and vector, the dial allow-list in the gateway's relay and agent, and p2preach --dial-allow-fleet; full suites of both Go modules

## How it was run

Go 1.27.5 as in CI, per module: gofmt -l empty, go vet, go build, go test -race -count=1 ./...; then check_api_docs.py and check_dco.py. The script is in artifacts/

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 59, failed 0, skipped 15 (packages); exit code 0; duration 365.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fa667893f8ee` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_081849Z_fleet_fa66789`
