# 2026-12-22_081843Z_bench_f769321 — NBS-41 provider: refuse or release; record reader details

- **Date (UTC) / duration:** 2026-12-22T08:18:43Z / 11.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f769321ba6cfdb489eefd33006f72ab0136fc8a4 / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

p2pbench refuses jobs for good or only releases them; sharepkg returns item scores and interval

## How it was run

go test -race -v ./internal/benchprov ./sharepkg ./cmd/p2pbench

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 94, failed 0, skipped 1 (tests); exit code 0; duration 11.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f769321ba6cf` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_081843Z_bench_f769321`
