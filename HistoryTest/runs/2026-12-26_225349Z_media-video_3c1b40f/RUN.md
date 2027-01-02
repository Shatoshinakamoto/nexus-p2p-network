# 2026-12-26_225349Z_media-video_3c1b40f — All gateway and node Go tests with video jobs

- **Date (UTC) / duration:** 2026-12-26T22:53:49Z / 330.8 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 3c1b40ffc485590cad1b8f5a36867bfec44aef66 / claude/project-thread-teq3go
- **Area / components under test:** media-video (unit test)
- **Machine:** cloud container

## What was tested and why

Every Go test of the gateway and the node after video jobs

## How it was run

go test ./... in both modules

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 79, failed 0, skipped 16 (packages); exit code 0; duration 330.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3c1b40ffc485` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225349Z_media-video_3c1b40f`
