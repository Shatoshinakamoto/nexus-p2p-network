# 2027-01-02_122551Z_media-music_e935d93 — Media jobs end to end with music (MusicGen small, testing only)

- **Date (UTC) / duration:** 2027-01-02T12:25:51Z / 191.1 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** e935d935fc62dc7bfd81c74618665906418ef986 / claude/project-thread-teq3go
- **Area / components under test:** media-music (e2e test)
- **Machine:** cloud container

## What was tested and why

Tool, picture, speech and music jobs through gateway and node with the real engine and real models; MusicGen small is CC-BY-NC, fetched with the owner's yes of 2026-12-27 for testing only

## How it was run

scripts/media_flow_e2e.py --also image,speech,music

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 191.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e935d935fc62` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_122551Z_media-music_e935d93`
