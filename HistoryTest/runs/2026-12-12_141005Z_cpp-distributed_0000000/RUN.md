# 2026-12-12_141005Z_cpp-distributed_0000000 — P2P-AI-Distributed/CPP ctest, Release (cancel, streaming, version negotiation)

- **Date (UTC) / duration:** 2026-12-12T14:10:05Z / 36.6 s
- **Requested by / task or thread:** PRC-E-16 F-09 F-10 F-11 build
- **Commit / branch / PR:** 0000000 / not recorded
- **Area / components under test:** cpp-distributed (unit test)
- **Machine:** cloud container

## What was tested and why

Full ctest of P2P-AI-Distributed/CPP after PRC-E-16, PRC-F-09, PRC-F-10, PRC-F-11 (caller cancel, per-token streaming hooks, stage Open version negotiation, serve protocol lines). Working tree not under git here; commit id 0000000 is a placeholder.

## How it was run

cmake -S P2P-AI-Distributed/CPP -B /tmp/b-rel -DCMAKE_BUILD_TYPE=Release -DP2PGPU_FETCH_DEPS=OFF -DCMAKE_PREFIX_PATH=/tmp/shim, build, ctest. System lz4/sodium/zstd via shim configs, OpenSSL mTLS on, no llama.cpp.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped not counted; exit code 0; duration 36.6 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_141005Z_cpp-distributed_0000000`
