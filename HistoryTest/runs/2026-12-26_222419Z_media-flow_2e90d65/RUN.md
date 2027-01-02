# 2026-12-26_222419Z_media-flow_2e90d65 — Tool, picture and speech jobs through real programs

- **Date (UTC) / duration:** 2026-12-26T22:24:19Z / 67.7 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 2e90d6551d1263c5658b0dfc7f582f0bd8556659 / claude/project-thread-teq3go
- **Area / components under test:** media-flow (e2e test)
- **Machine:** cloud container

## What was tested and why

The media job kinds flow, image and speech with a real gateway, node and nexus-runtime

## How it was run

scripts/media_flow_e2e.py --also image,speech; engine branch release build; sd21-base (openrail++), vits-ljs, whisper-tiny, safety classifiers; 256 px picture, 8 steps

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 67.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `2e90d6551d12` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_222419Z_media-flow_2e90d65`
