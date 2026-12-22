# 2026-12-22_083049Z_bench_421d221 — Hugging Face benchmark API, model with a known score

- **Date (UTC) / duration:** 2026-12-22T08:30:49Z / 239.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 421d2218cd7a69f47756ad86d2682448ddfe12cc (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

Same gate with Qwen2.5-0.5B-Instruct (earlier measured GSM8K 0.51 as Q4_K_M GGUF), because SmolLM2-135M scored 0 of 40 and a zero cannot show that scoring and combining work

## How it was run

scripts/real/nbs_hf_runner_e2e.sh as user nbsprov, NBS_LIMIT=12, CPU only

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 239.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `421d2218cd7a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_083049Z_bench_421d221`
