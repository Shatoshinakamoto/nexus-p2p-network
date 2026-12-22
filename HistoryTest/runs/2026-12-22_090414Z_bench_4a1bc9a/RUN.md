# 2026-12-22_090414Z_bench_4a1bc9a — Own-model scoring and minimum-score routing, end to end

- **Date (UTC) / duration:** 2026-12-22T09:04:14Z / 129.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4a1bc9abb8e78bfab285004146b86c6316df37e1 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

NBS-45/46: a real gateway, two real nodes and a real model; p2pbench own scores it, requests with a minimum score go to the scored node only, and a user's job stops a scoring run

## How it was run

scripts/real/nbs_own_score_e2e.sh as an unprivileged user; nexus-runtime on CPU with Qwen2.5-0.5B-Instruct Q4_K_M; 6 GSM8K questions

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 129.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4a1bc9abb8e7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_090414Z_bench_4a1bc9a`
