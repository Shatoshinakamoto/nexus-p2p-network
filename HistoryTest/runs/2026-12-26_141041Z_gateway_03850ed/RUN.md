# 2026-12-26_141041Z_gateway_03850ed — Audit plans: whole gateway suite

- **Date (UTC) / duration:** 2026-12-26T14:10:41Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 03850ed9d0946cf0923b8e32c747f9b933e940d2 / claude/project-thread-8ifzon
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

POST /v1/audits/plan, the wider upload list and every other gateway package after the change.

## How it was run

go test ./... in P2P-AI-Gateways/Go with Go 1.27.5; packages gateway and uploads also with -race.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

25 packages with tests pass. The first race run failed in TestAuditPlanRoute because .patch files were refused; after the repair both packages pass with -race. The counts are packages.

passed 25, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `03850ed9d094` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/gateway-race-first-run.log`: log of the run
- `logs/gateway-race-gateway-uploads.log`: log of the run
- `logs/gw-all.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141041Z_gateway_03850ed`
