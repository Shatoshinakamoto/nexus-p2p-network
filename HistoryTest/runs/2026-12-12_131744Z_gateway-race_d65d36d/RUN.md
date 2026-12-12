# 2026-12-12_131744Z_gateway-race_d65d36d — Race detector on contributor accounts, shared ledger and credits tests

- **Date (UTC) / duration:** 2026-12-12T13:17:44Z / 44.3 s
- **Requested by / task or thread:** thread: contributor accounts with MFA (PRC-B-31/32/33)
- **Commit / branch / PR:** d65d36d3388d68b3ee6eb96e36329babc57efd73 (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway-race (unit test)
- **Machine:** cloud container

## What was tested and why

go test -race on the new contributor-account, shared-ledger (concurrent cover across two replicas) and existing credits tests, plus the account service contribute-scope tests.

## How it was run

cd P2P-AI-Gateways/Go && go test -race -count=1 -v ./internal/gateway/ -run 'Contributor|CreditLedger|Credits' && go test -race -count=1 -v ./internal/accounts/ -run 'Contribute|Operate'

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 16, failed 0, skipped 0 (tests); exit code 0; duration 44.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d65d36d3388d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_131744Z_gateway-race_d65d36d`
