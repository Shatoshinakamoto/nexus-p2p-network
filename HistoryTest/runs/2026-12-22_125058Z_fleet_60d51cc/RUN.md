# 2026-12-22_125058Z_fleet_60d51cc — SHP-N1 node keeper after the rebase: node module tests again without gitleaks on PATH

- **Date (UTC) / duration:** 2026-12-22T12:50:58Z / 126.0 s
- **Requested by / task or thread:** net-fleet-log worker (SHP-N1 node keeper)
- **Commit / branch / PR:** 60d51cc02bd8a87dba3b1b7c17eb44053125b586 / not recorded
- **Area / components under test:** fleet (integration test)
- **Machine:** cloud container

## What was tested and why

The replay 2026-12-22_123639Z_fleet_60d51cc failed in one test, internal/lab TestRunScanWithHARAndApprovedWhatWeb, because a gitleaks binary was on PATH for that run. This run repeats the whole node module with -race on the same commit without it.

## How it was run

bash /tmp/shpn1k/rerun2.sh in the worktree, Go 1.27.5, GOFLAGS=-p=2. Same commit as the failed replay; nothing was changed between the two runs except PATH.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 37, failed 0, skipped 8 (packages); exit code 0; duration 126.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash rerun2.sh from the repository root (artifacts/rerun2.sh)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/rerun2.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_125058Z_fleet_60d51cc`
