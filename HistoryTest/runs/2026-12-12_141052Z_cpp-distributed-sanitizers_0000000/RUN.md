# 2026-12-12_141052Z_cpp-distributed-sanitizers_0000000 — P2P-AI-Distributed/CPP ctest under ASan + UBSan (P2PGPU_SANITIZE=ON)

- **Date (UTC) / duration:** 2026-12-12T14:10:52Z / 36.9 s
- **Requested by / task or thread:** PRC-F-39 build
- **Commit / branch / PR:** 0000000 / not recorded
- **Area / components under test:** cpp-distributed-sanitizers (unit test)
- **Machine:** cloud container

## What was tested and why

Full ctest of P2P-AI-Distributed/CPP built with -DP2PGPU_SANITIZE=ON (AddressSanitizer + UndefinedBehaviorSanitizer, no UBSan recovery). First sanitizer run found signed overflow in execution_plan.hpp authorize_plan (extreme expires_at_s - issued_at_s, CWE-190), fixed with __builtin_sub_overflow; this run is after the fix. Commit id 0000000 is a placeholder (no git here).

## How it was run

cmake -S P2P-AI-Distributed/CPP -B /tmp/b-san -DCMAKE_BUILD_TYPE=RelWithDebInfo -DP2PGPU_SANITIZE=ON -DP2PGPU_FETCH_DEPS=OFF -DCMAKE_PREFIX_PATH=/tmp/shim, build, ctest. GCC 13.3, leak detection on (ASan default on Linux).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped not counted; exit code 0; duration 36.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0000000` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_141052Z_cpp-distributed-sanitizers_0000000`
