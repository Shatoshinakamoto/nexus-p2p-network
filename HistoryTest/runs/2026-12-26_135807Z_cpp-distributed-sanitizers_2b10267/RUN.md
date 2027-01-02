# 2026-12-26_135807Z_cpp-distributed-sanitizers_2b10267 — C++ runtime under AddressSanitizer and UndefinedBehaviorSanitizer, after the lz4 empty-input fix

- **Date (UTC) / duration:** 2026-12-26T13:58:07Z / 36.8 s
- **Requested by / task or thread:** finish-distributed-runtime-rows
- **Commit / branch / PR:** 2b102670bf422da02a17627f48f468685cdd6250 / not recorded
- **Area / components under test:** cpp-distributed-sanitizers (unit test)
- **Machine:** cloud container

## What was tested and why

Same as the run before it, whose one failure (fuzz_decompress, null pointer arithmetic inside lz4 for an empty input) is fixed in compression.cpp.

## How it was run

cmake -DP2PGPU_SANITIZE=ON, ctest -j 3

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 8; duration 36.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 8.

## How to reproduce

cmake -S P2P-AI-Distributed/CPP -B build-asan -G Ninja -DP2PGPU_SANITIZE=ON && cmake --build build-asan && ctest --test-dir build-asan

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135807Z_cpp-distributed-sanitizers_2b10267`
