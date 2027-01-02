# 2026-12-26_214110Z_media-flow_029e9b3 — Gateway and node tests with media tool jobs

- **Date (UTC) / duration:** 2026-12-26T21:41:10Z / 234.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 029e9b3bfea715e6530c7997a5ad762a995fc475 / claude/project-thread-teq3go
- **Area / components under test:** media-flow (unit test)
- **Machine:** cloud container

## What was tested and why

Media tool jobs and that nothing else of the Go gateway and node changed

## How it was run

go test of both modules

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 1; duration 234.0 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `029e9b3bfea7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_214110Z_media-flow_029e9b3`
