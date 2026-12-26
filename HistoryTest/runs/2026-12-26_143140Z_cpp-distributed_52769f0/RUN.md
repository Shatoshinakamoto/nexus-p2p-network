# 2026-12-26_143140Z_cpp-distributed_52769f0 — C++ runtime suite with llama.cpp and a real model

- **Date (UTC) / duration:** 2026-12-26T14:31:40Z / 59.7 s
- **Requested by / task or thread:** Finish network distributed runtime rows
- **Commit / branch / PR:** 52769f024e941a6454db286f35fb0b0a80f26454 / claude/project-thread-ubjtbh
- **Area / components under test:** cpp-distributed (integration test)
- **Machine:** cloud container

## What was tested and why

All ctest tests with a real model, on the final sources

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 59.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cmake -DP2PGPU_WITH_LLAMA=ON; P2PGPU_TEST_MODEL=<gguf> ctest

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143140Z_cpp-distributed_52769f0`
