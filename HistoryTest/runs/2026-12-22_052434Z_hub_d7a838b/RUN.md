# 2026-12-22_052434Z_hub_d7a838b — CSH-17 verified publisher badge

- **Date (UTC) / duration:** 2026-12-22T05:24:34Z / 39.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d7a838b34e7b9a4a2ae9bdd51d2a8c3ddb18ca0d / not recorded
- **Area / components under test:** hub (integration test)
- **Machine:** cloud container

## What was tested and why

MFA (contribute scope) binding of publisher keys with single-use gateway-bound proofs; badge and verified filter on hub listings; refusals (other gateway, other key, reused challenge, extra key, other account); admin list/delete; restart from file; damaged file refused; no badge without accounts; p2pshare publisher-proof message

## How it was run

bash csh17_check.sh (also full go test -race ./... in P2P-AI-Gateways/Go: all ok)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 52, failed 0, skipped 0 (tests); exit code 0; duration 39.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash /tmp/csh17/csh17_check.sh from the repo root

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/csh17_check.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_052434Z_hub_d7a838b`
