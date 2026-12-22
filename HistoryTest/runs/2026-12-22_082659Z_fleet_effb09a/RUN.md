# 2026-12-22_082659Z_fleet_effb09a — SHP-N1/N2 CI replay after rebase

- **Date (UTC) / duration:** 2026-12-22T08:26:59Z / 486.5 s
- **Requested by / task or thread:** SHP-N1/SHP-N2 gap closure
- **Commit / branch / PR:** effb09a0436f61ba0a3aba0a84f9dc305446862f / not recorded
- **Area / components under test:** fleet (integration test)
- **Machine:** cloud container

## What was tested and why

both Go modules after rebasing the fleet signer and dial allow-lists onto the new origin/main

## How it was run

artifacts/replay.sh: Go 1.27.5 gofmt, vet, build, go test -race -count=1 ./... in both modules, API docs and DCO checks

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 59, failed 0, skipped 15 (packages); exit code 0; duration 486.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `effb09a0436f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_082659Z_fleet_effb09a`
