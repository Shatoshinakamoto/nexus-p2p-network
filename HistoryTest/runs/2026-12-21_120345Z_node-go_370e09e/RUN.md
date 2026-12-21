# 2026-12-21_120345Z_node-go_370e09e — NSR-33b after merging main: node go test -race

- **Date (UTC) / duration:** 2026-12-21T12:03:45Z / 92.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 370e09e43f286eacc84e9950b1f950c72e7646cd / not recorded
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Node module suite on the merge of NSR-33b with origin/main (new benchprov package, p2pbench).

## How it was run

go test -race -count=1 ./... in P2P-AI-Nodes/Go.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 31, failed 0, skipped 10 (packages); exit code 0; duration 92.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `370e09e43f28` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_120345Z_node-go_370e09e`
