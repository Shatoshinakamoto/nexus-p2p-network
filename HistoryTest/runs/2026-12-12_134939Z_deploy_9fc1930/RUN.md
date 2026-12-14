# 2026-12-12_134939Z_deploy_9fc1930 — node entrypoint + volunteer hardware (concurrency from Ollama)

- **Date (UTC) / duration:** 2026-12-12T13:49:39Z / 10.4 s
- **Requested by / task or thread:** claude-thread
- **Commit / branch / PR:** 9fc1930f17f9ba034bc4fa2fce729c89fa3c823e / not recorded
- **Area / components under test:** deploy (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 48, failed 0, skipped 0 (tests); exit code 0; duration 10.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9fc1930f17f9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_134939Z_deploy_9fc1930`
