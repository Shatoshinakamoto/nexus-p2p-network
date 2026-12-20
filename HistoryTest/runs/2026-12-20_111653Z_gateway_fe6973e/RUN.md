# 2026-12-20_111653Z_gateway_fe6973e — Owner-only gateway files on Windows (ENW-PC-1 CWE-732 fix)

- **Date (UTC) / duration:** 2026-12-20T11:16:53Z / 182.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fe6973ebfdcd35777805dcc38024cbe86d55b901 / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

writeFileAtomic owner-only temp files via accounts.CreatePrivateTemp; commons folders RestrictDir; Windows type-check; full accounts+gateway packages

## How it was run

GOOS=windows go vet + go vet + go test -count=1 on accounts and gateway

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 15, failed 0, skipped 0 (tests); exit code 0; duration 182.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Gateways/Go && GOOS=windows go vet ./internal/accounts ./internal/gateway && go vet ./internal/accounts ./internal/gateway && go test -count=1 -v ./internal/accounts ./internal/gateway

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_111653Z_gateway_fe6973e`
