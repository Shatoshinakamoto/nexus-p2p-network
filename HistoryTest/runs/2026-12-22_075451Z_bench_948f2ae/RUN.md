# 2026-12-22_075451Z_bench_948f2ae — Hugging Face fetch for benchmark providers (NBS-41), live download

- **Date (UTC) / duration:** 2026-12-22T07:54:51Z / 2.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 948f2aeb352d1b4b8bd8d2e51ec56428698e2d71 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

One very small public Apache-2.0 model (stas/tiny-random-llama-2, 211 KB safetensors) pinned by commit from the real huggingface.co and its CDN; the .py file and tokenizer.model of the repo are not fetched; the scratch folder is empty afterwards; fake gateway

## How it was run

NEXUS_BENCH_HF_LIVE=1 go test -run TestHFLive, once

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 2.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `948f2aeb352d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_075451Z_bench_948f2ae`
