# 2026-12-22_085331Z_reach_ba5f99f — SHP-N4 signed relay directory: CI replay of both Go modules

- **Date (UTC) / duration:** 2026-12-22T08:53:31Z / 579.2 s
- **Requested by / task or thread:** SHP-N4
- **Commit / branch / PR:** ba5f99f9c24011f2c7e99a9de4a9cede09775724 (plus uncommitted changes) / not recorded
- **Area / components under test:** reach (integration test)
- **Machine:** cloud container

## What was tested and why

the signed relay list, listening on several pinned relays, device keys in the node dialer and p2pegress; the gateway module compiles the reach package

## How it was run

artifacts/replay.sh: Go 1.27.5 gofmt, vet, go test -race -count=1 ./..., build and govulncheck v1.9.0 in both modules, API docs and DCO checks (docs edits of the same change were uncommitted)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 1; duration 579.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `ba5f99f9c240` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/replay.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_085331Z_reach_ba5f99f`
