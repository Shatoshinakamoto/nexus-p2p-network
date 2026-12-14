# 2026-12-13_111430Z_gateway_2da7165 — Gateway suite after the connector scope split

- **Date (UTC) / duration:** 2026-12-13T11:14:30Z / 181.6 s
- **Requested by / task or thread:** claude-thread
- **Commit / branch / PR:** 2da7165750c54dc08f5902451994d850a11eb9d2 / claude/project-thread-3srx2a
- **Area / components under test:** gateway (unit test)
- **Machine:** cloud container

## What was tested and why

go test ./... after grantedScopes

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped 6 (packages); exit code 0; duration 181.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2da7165750c5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_111430Z_gateway_2da7165`
