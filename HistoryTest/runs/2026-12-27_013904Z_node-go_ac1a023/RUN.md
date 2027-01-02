# 2026-12-27_013904Z_node-go_ac1a023 — Provider tests, all files on the stand-in program

- **Date (UTC) / duration:** 2026-12-27T01:39:04Z / 22.9 s
- **Requested by / task or thread:** benchmark scoring thread
- **Commit / branch / PR:** ac1a0234f1eda0337301b1a3c34b8164eeb7dfd2 / not recorded
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

benchprov, p2pbench and sharepkg after moving own, swarm work, network job and stop tests off shell scripts

## How it was run

go vet for linux, windows and darwin, then go test -race -v on Linux; Windows itself not run here

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 303, failed 0, skipped 1 (tests); exit code 0; duration 22.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ac1a0234f1ed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_013904Z_node-go_ac1a023`
