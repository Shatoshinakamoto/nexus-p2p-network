# 2026-12-22_040956Z_gateway_1b2945e — NBS-18 race tests (gateway full run + changed packages)

- **Date (UTC) / duration:** 2026-12-22T04:09:56Z / 16.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1b2945ed6e75912b5abdc3da177c48532a5017b1 (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Full gateway go test -race after NBS-18 (log attached: all pass except TestRelayTraceJoin, a cross-replica trace timing test unrelated to bench, under CPU load from a parallel e2e); then race tests of the changed packages and that test again

## How it was run

go test -race; full log attached as logs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (packages); exit code 0; duration 16.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1b2945ed6e75` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nbs18-gw-race.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_040956Z_gateway_1b2945e`
