# 2026-12-26_133441Z_nodes_b5771a7 — All five node programs and the clients after the load limit and unload fixes

- **Date (UTC) / duration:** 2026-12-26T13:34:41Z / not recorded
- **Requested by / task or thread:** Fix P2P-AI network safety and trust faults
- **Commit / branch / PR:** b5771a7dc / claude/project-thread-asvsel
- **Area / components under test:** nodes (unit test)
- **Machine:** cloud container

## What was tested and why

The Go, Python, Rust, TypeScript and C++ nodes and the Go, Python and TypeScript clients with the new limits.

## How it was run

Go with the race detector; Python pytest; cargo test; node --test; CMake and ctest. Rust and C++ ran again on 23597fd0b77c40afbe8c9ad4a05d65caa2737c72, whose node code is the same.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Go nodes 1,853 passed and 17 skipped, Go clients 26 passed, Python node 1,086 passed and 8 skipped, Python clients 12, TypeScript nodes 346 passed and 4 skipped, clients 12, gateway core 75, Rust 209 passed, C++ 1 of 1 test programs.

passed 3620, failed 0, skipped 29.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `b5771a7dc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/clients-py.log`: log of the run
- `logs/cpp.log`: log of the run
- `logs/rust.log`: log of the run
- `logs/ts-P2P-AI-Clients.log`: log of the run
- `logs/ts-P2P-AI-Nodes.log`: log of the run
- `logs/ts-decentralized.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/clients-go-tests.txt`: result file
- `results/node-go-tests.txt`: result file
- `results/node-python.xml`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_133441Z_nodes_b5771a7`
