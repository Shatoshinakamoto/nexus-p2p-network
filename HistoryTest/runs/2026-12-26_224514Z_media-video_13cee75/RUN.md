# 2026-12-26_224514Z_media-video_13cee75 — A video job through a real gateway, node and NEXUS Engine

- **Date (UTC) / duration:** 2026-12-26T22:45:14Z / 108.1 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 13cee7537c57c5c7d037f06bdca2509cdd608d61 / claude/project-thread-teq3go
- **Area / components under test:** media-video (e2e test)
- **Machine:** cloud container

## What was tested and why

Tool jobs and a 4-frame 256 px clip on a real runtime with SD 2.1 on a CPU; the runtime has the unpushed one-line route change (--p2p-media serves video)

## How it was run

scripts/media_flow_e2e.py --also video

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 108.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `13cee7537c57` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_224514Z_media-video_13cee75`
