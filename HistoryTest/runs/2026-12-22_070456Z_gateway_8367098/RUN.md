# 2026-12-22_070456Z_gateway_8367098 — Benchmark credits into the contributor ledger (NBS-18)

- **Date (UTC) / duration:** 2026-12-22T07:04:56Z / 58.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 83670985595b87df14efb62509884ab9e9e18e5d (plus uncommitted changes) / not recorded
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

bench_credits.go: confirmed shards book GATEWAY_BENCH_CREDIT_TOKENS pending credit per confirming provider key, strikes void it, replay books nothing twice, config refused without credits/verification; plus existing verify and credits tests

## How it was run

go test -race on the gateway package for the bench credits, bench verify and contributor credits tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 0 (tests); exit code 0; duration 58.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `83670985595b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_070456Z_gateway_8367098`
