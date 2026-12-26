# 2026-12-26_140049Z_cpp-distributed-sanitizers_c57ba5e — C++ runtime under the sanitizers, after both lz4 empty-size fixes

- **Date (UTC) / duration:** 2026-12-26T14:00:49Z / 36.9 s
- **Requested by / task or thread:** finish-distributed-runtime-rows
- **Commit / branch / PR:** c57ba5e971a5ac7f4ef6cdf668b66c86a53af1bc / not recorded
- **Area / components under test:** cpp-distributed-sanitizers (unit test)
- **Machine:** cloud container

## What was tested and why

All tests with AddressSanitizer and UndefinedBehaviorSanitizer. The two runs before it stopped in fuzz_decompress: null pointer arithmetic inside lz4 for an empty input, then for a declared output size of 0.

## How it was run

cmake -DP2PGPU_SANITIZE=ON, ctest -j 3, no llama.cpp

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 36.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cmake -S P2P-AI-Distributed/CPP -B build-asan -G Ninja -DP2PGPU_SANITIZE=ON && cmake --build build-asan && ctest --test-dir build-asan

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_140049Z_cpp-distributed-sanitizers_c57ba5e`
