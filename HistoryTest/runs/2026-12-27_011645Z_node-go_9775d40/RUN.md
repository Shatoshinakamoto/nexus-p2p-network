# 2026-12-27_011645Z_node-go_9775d40 — Provider tests with the stand-in runner program

- **Date (UTC) / duration:** 2026-12-27T01:16:45Z / 40.4 s
- **Requested by / task or thread:** benchmark scoring thread
- **Commit / branch / PR:** 9775d40fcad587fbbfaaf6c3f085dcc648832183 / not recorded
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

benchprov, p2pbench and sharepkg after replacing the shell stand-in; vet for linux, windows and darwin

## How it was run

go vet for three systems, then go test -race -v; Windows itself not run here

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 303, failed 0, skipped 1 (tests); exit code 0; duration 40.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9775d40fcad5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_011645Z_node-go_9775d40`
