# 2026-12-26_182305Z_train-board_8d1ee0c — Training board from the desktop's side with a real model (LTS-8): order, offers, release, carry, own check, credits

- **Date (UTC) / duration:** 2026-12-26T18:23:05Z / 657.9 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 8d1ee0cbe62ef730449177034a5213fe67e91aa2 / not recorded
- **Area / components under test:** train-board (e2e test)
- **Machine:** cloud container

## What was tested and why

One gateway with the training board and two provider machines; the requester works through the route of nexus-runtime serve that NEXUS Desktop uses, and p2pai train carry moves the files. Programs built from this repository and from nexus-engine 480342920.

## How it was run

TRAIN_VIA=desktop; Qwen2.5-0.5B-Instruct Q4_K_M; 160 GSM8K training rows (the provider holds the last tenth back), 24 rows of the requester's own, 40 steps, learning rate 0.0002, rank 8; loopback only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 657.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8d1ee0cbe62e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_182305Z_train-board_8d1ee0c`
