# 2026-12-26_135343Z_cpp-distributed_bec0678 — C++ runtime: ctest 24 of 24 with a real model

- **Date (UTC) / duration:** 2026-12-26T13:53:43Z / not recorded
- **Requested by / task or thread:** finish-distributed-runtime-rows
- **Commit / branch / PR:** bec06785ce6f7147600491f4a11ee993aa1c4d7b / not recorded
- **Area / components under test:** cpp-distributed (unit test)
- **Machine:** cloud container

## What was tested and why

Chains of three stages, checkpoints, failover, fair queue, link probe and planner, f16 and adaptive activations, collectives (test_pipeline), the same over mTLS (test_mtls cases 33-35), control message vectors in C++ and Python, fuzz cases.

## How it was run

cmake with P2PGPU_WITH_LLAMA=ON, qwen2.5-0.5b-instruct q8_0, ctest

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 24, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

24 of 24

## How to reproduce

P2PGPU_TEST_MODEL=... P2PGPU_TEST_MODEL_SHA256=... ctest --test-dir build

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ctest-llama.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135343Z_cpp-distributed_bec0678`
