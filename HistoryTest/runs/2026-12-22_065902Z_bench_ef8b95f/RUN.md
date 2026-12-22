# 2026-12-22_065902Z_bench_ef8b95f — NBS-19 sealed vault provider side (p2pbench vault-key/vault-open)

- **Date (UTC) / duration:** 2026-12-22T06:59:02Z / 8.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ef8b95f8537e297b7f7774d1fda058d827b1c4d8 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

go test internal/benchprov (incl. TestVault: opens the master's TypeScript envelope vector, refuses other job/key/changed byte/relabel; key file owner-only) + cmd/p2pbench; CLI round trip as non-root user nobody

## How it was run

go test -race; build p2pbench; runuser -u nobody p2pbench vault-open/vault-key

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (packages); exit code 0; duration 8.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ef8b95f8537e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_065902Z_bench_ef8b95f`
