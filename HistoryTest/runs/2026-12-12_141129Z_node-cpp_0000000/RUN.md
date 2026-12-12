# 2026-12-12_141129Z_node-cpp_0000000 — P2P-AI-Nodes/CPP p2pnode_tests (hello protocol range and answer check)

- **Date (UTC) / duration:** 2026-12-12T14:11:29Z / 51.9 s
- **Requested by / task or thread:** PRC-F-32 build
- **Commit / branch / PR:** 0000000 / not recorded
- **Area / components under test:** node-cpp (unit test)
- **Machine:** cloud container

## What was tested and why

Full p2pnode_tests of the C++ node after PRC-F-32: hello carries protocol_min/max; a gateway answer outside 1..1 is refused. New test hello_announces_protocol_range_and_checks_the_answer. Commit id 0000000 is a placeholder (no git here).

## How it was run

Dependencies taken from their pinned URLs where reachable (httplib.h v0.62.0 and monocypher 4.0.2 matched their SHA-256 pins), system nlohmann-json and zlib via stub CMake targets (github.com blocked); cmake -DFETCHCONTENT_SOURCE_DIR_*=..., build, ctest with P2P_NODE_GPU_PROBE=0.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 181, failed 0, skipped not counted; exit code 0; duration 51.9 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_141129Z_node-cpp_0000000`
