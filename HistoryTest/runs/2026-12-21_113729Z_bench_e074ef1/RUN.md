# 2026-12-21_113729Z_bench_e074ef1 — NBS-15/17 provider end to end: real gateway queue + p2pbench + NEXUS adapters

- **Date (UTC) / duration:** 2026-12-21T11:37:29Z / 13.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e074ef11 / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

Gateway (GATEWAY_BENCH=on, signed queue file, results folder) queues a GSM8K job for Qwen2.5-0.5B-Instruct Q4_K_M; an over-sized floor gets nothing; p2pbench once (non-root user) claims, runs scripts/bench/p2pbench-nexus-runner.sh (nbs_adapters.py, 2 items, against native nexus-runtime serve), uploads the signed record, leaves the scratch folder empty; gateway restart replays the queue; owner downloads the record (provider cannot), nexus-bench verify --require-pq and score accept it (N1, usage hardware cpu-provider)

## How it was run

runuser -u <non-root user> -- env NBS_ENGINE=<nexus-engine> NBS_PACK=<verified gsm8k pack> NBS_ENDPOINT=http://127.0.0.1:11520 NBS_MODEL=qwen2.5-0.5b-instruct-q4_k_m NBS_MODEL_CID=bafy... GATEWAY_BIN=<built cmd/gateway> P2PBENCH_BIN=<built cmd/p2pbench> bash scripts/real/nbs_provider_e2e.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

PASS: job submitted and still submitted after restart; downloaded record verifies with PQ and scores gsm8k 1.0 (2 items) N1; workspace removed

passed not counted, failed not counted, skipped not counted; exit code 0; duration 13.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

build both binaries, serve the model, run the command above as a non-root user

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_113729Z_bench_e074ef1`
