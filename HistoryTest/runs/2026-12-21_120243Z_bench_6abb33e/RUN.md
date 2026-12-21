# 2026-12-21_120243Z_bench_6abb33e — NBS-16 end to end: signed adverts required, random assignment, automatic Quick jobs, real model

- **Date (UTC) / duration:** 2026-12-21T12:02:43Z / 11.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6abb33e5ebf140e342f15c86f9ed7599758b3946 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

Real gateway (GATEWAY_BENCH=on, durable queue, results folder, GATEWAY_BENCH_ADVERTS=required, GATEWAY_BENCH_ASSIGN=random) and p2pbench once with --advert-key running the NEXUS adapters (GSM8K, 2 items) against Qwen2.5-0.5B-Instruct Q4_K_M on nexus-runtime

## How it was run

runuser -u nbsprov (p2pbench refuses root) scripts/real/nbs_provider_e2e.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 11.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6abb33e5ebf1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_120243Z_bench_6abb33e`
