# 2026-12-12_201247Z_enw10-small-model_5970811 — ENW-10 hybrid: replay commons skills, model only for steps an app update removed (Qwen2.5 1.5B, 3B)

- **Date (UTC) / duration:** 2026-12-12T20:12:47Z / 73.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 597081164a3a2ade67acde2a02524aad93cdd042 / not recorded
- **Area / components under test:** enw10-small-model (eval test)
- **Machine:** cloud container

## What was tested and why

Whether skill replay with a small-model fallback beats the model alone

## How it was run

bash /tmp/enw10hyb.sh against nexus-runtime serve on loopback

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 73.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `597081164a3a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/enw10hyb/enw10-hybrid-qwen1.5b.json`: result file
- `results/enw10hyb/enw10-hybrid-qwen3b.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_201247Z_enw10-small-model_5970811`
