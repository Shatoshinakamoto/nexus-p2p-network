# 2026-12-26_140126Z_cpp-distributed_c57ba5e — C++ runtime: ctest as in CI (no llama.cpp), final sources

- **Date (UTC) / duration:** 2026-12-26T14:01:26Z / 36.6 s
- **Requested by / task or thread:** finish-distributed-runtime-rows
- **Commit / branch / PR:** c57ba5e971a5ac7f4ef6cdf668b66c86a53af1bc / not recorded
- **Area / components under test:** cpp-distributed (unit test)
- **Machine:** cloud container

## What was tested and why

Release build with the default options, as the CI job builds it.

## How it was run

ctest -j 3

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 36.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cmake -S P2P-AI-Distributed/CPP -B build-rt -G Ninja && cmake --build build-rt && ctest --test-dir build-rt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_140126Z_cpp-distributed_c57ba5e`
