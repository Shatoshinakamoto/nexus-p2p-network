# 2026-12-22_091010Z_gateway_548337d — Agent guardrail data race: gateway package after the fix

- **Date (UTC) / duration:** 2026-12-22T09:10:10Z / 291.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 548337d1efbb078de9865a3ae81e234aec5ba94b (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (integration test)
- **Machine:** cloud container

## What was tested and why

The one package that failed in run 2026-12-22_085331Z_reach_ba5f99f (data race in the agent guardrail summary, already on main before SHP-N4).

## How it was run

gofmt, vet and build of the gateway module with Go 1.27.5, guardrail tests 20 times and the whole internal/gateway package once, all with -race.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (packages); exit code 0; duration 291.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash artifacts/rerun.sh from the repository root

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/rerun.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_091010Z_gateway_548337d`
