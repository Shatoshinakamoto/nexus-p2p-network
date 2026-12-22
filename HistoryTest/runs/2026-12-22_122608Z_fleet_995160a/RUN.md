# 2026-12-22_122608Z_fleet_995160a — SHP-N1 node keeper: node module tests again after a port clash in an untouched reach test

- **Date (UTC) / duration:** 2026-12-22T12:26:08Z / 232.2 s
- **Requested by / task or thread:** net-fleet-log worker (SHP-N1 node keeper)
- **Commit / branch / PR:** 995160a97a1db2ee494c2c64cf59daec3da07454 / not recorded
- **Area / components under test:** fleet (integration test)
- **Machine:** cloud container

## What was tested and why

The full replay 2026-12-22_120832Z_fleet_995160a failed in one test, internal/reach TestPunchTCPRefusesWrongKeyAndALPN, with 'bind: address already in use' on a loopback port. This change does not touch internal/reach. This run repeats that test 20 times alone and then the whole node module with -race on the same commit, to see whether the failure repeats.

## How it was run

bash /tmp/shpn1k/rerun.sh in the worktree, Go 1.27.5, GOFLAGS=-p=2. Same commit as the failed replay; nothing was changed between the two runs.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 38, failed 0, skipped 8 (packages); exit code 0; duration 232.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash rerun.sh from the repository root (artifacts/rerun.sh)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/rerun.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_122608Z_fleet_995160a`
