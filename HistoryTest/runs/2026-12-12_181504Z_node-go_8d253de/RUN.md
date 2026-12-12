# 2026-12-12_181504Z_node-go_8d253de — Go node suite incl. TLS refusal log lines (PC finding)

- **Date (UTC) / duration:** 2026-12-12T18:15:04Z / 76.7 s
- **Requested by / task or thread:** claude-thread
- **Commit / branch / PR:** 8d253dee80ffc06f3e200b51bd7dd5b45dffb5bb / not recorded
- **Area / components under test:** node-go (unit test)
- **Machine:** cloud container

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 24, failed 0, skipped 7 (packages); exit code 0; duration 76.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8d253dee80ff` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_181504Z_node-go_8d253de`
