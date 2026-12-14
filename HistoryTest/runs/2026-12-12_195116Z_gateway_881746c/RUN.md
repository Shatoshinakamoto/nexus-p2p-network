# 2026-12-12_195116Z_gateway_881746c — Gateway package after GATEWAY_OFFLINE_LAB_REQUIRE_APPROVAL

- **Date (UTC) / duration:** 2026-12-12T19:51:16Z / 170.6 s
- **Requested by / task or thread:** tool-integrations thread
- **Commit / branch / PR:** 881746c55ac6f23d4b2321b84794978fb27277aa / PR 725
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Gateway side of the operator-required lab approvals: config read (lower-cased, sorted), start-up validation (ids only, not all, no repeats, at most 16), labJobSpec (require_approval only when set), verifyLabAttestation refuses a signed list that differs (dropped, added, partial), config schema row; plus the whole internal/gateway package as regression.

## How it was run

go test -count=1 -v ./internal/gateway/ with the local nodes module (replace directive)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1642, failed 0, skipped 14 (tests); exit code 0; duration 170.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && go test -count=1 -v ./internal/gateway/

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_195116Z_gateway_881746c`
