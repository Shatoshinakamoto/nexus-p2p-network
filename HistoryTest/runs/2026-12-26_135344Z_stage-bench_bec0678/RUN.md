# 2026-12-26_135344Z_stage-bench_bec0678 — Split pipeline and collectives benchmarks on one machine

- **Date (UTC) / duration:** 2026-12-26T13:53:44Z / not recorded
- **Requested by / task or thread:** finish-distributed-runtime-rows
- **Commit / branch / PR:** bec06785ce6f7147600491f4a11ee993aa1c4d7b / not recorded
- **Area / components under test:** stage-bench (other test)
- **Machine:** cloud container

## What was tested and why

Codec, activation type, prompt chunk, KV cache, weight quantization, and ring collectives. Links other than loopback are emulated by delays.

## How it was run

p2p_stage_bench on qwen2.5-0.5b q8_0 and q4_k_m, split 12, 128 prompt and 16 new tokens, 4 threads

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

all runs gave the same 16 tokens

## How to reproduce

docs/commands/p2p-stage-bench.md

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/bench-q4.jsonl`: result file
- `results/bench-q8.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135344Z_stage-bench_bec0678`
