# 2026-12-26_225411Z_bench_83854f9 — Hugging Face benchmark of one GGUF file, and a model split into three files

- **Date (UTC) / duration:** 2026-12-26T22:54:11Z / not recorded
- **Requested by / task or thread:** thread: network benchmark scoring
- **Commit / branch / PR:** 83854f9ed / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

Qwen2.5-0.5B-Instruct-GGUF q2_k through the whole path: 0.125 on 8 questions, the second developer got the same score at once; a local GGUF whole and in three files gave the same scores

## How it was run

NBS_HF_REPO, NBS_HF_FILE and NBS_GGUF with scripts/real/nbs_hf_runner_e2e.sh

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `83854f9ed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/real-hffile.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225411Z_bench_83854f9`
