# 2026-12-21_115120Z_gateway_7197867 — NSR-33b node co-signed served records + payout split: gateway go test -race (all packages)

- **Date (UTC) / duration:** 2026-12-21T11:51:20Z / 299.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 71978676f8ff3174f2d014bdb195a9521c2499e9 (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

Gateway after adding pay_served.go: attestation nonce in the signed run command for job_attest_v1 nodes, node signature verified against the session key, co-signed served records in the pay ledger (mixed-kind reload, tamper refusal), payout split to the node's contributor, GET /v1/p2p/pay/payouts, nonce stripped for non-local nodes; plus every existing package.

## How it was run

go test -race -count=1 ./... in P2P-AI-Gateways/Go (Go 1.27.5).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 22, failed 0, skipped 6 (packages); exit code 0; duration 299.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `71978676f8ff` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_115120Z_gateway_7197867`
