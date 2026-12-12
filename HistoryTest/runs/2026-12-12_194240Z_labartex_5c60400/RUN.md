# 2026-12-12_194240Z_labartex_5c60400 — ARTEX lab image build, increment 4

- **Date (UTC) / duration:** 2026-12-12T19:42:40Z / 37.1 s
- **Requested by / task or thread:** ADR-063 increment 4 PC validation
- **Commit / branch / PR:** 5c604009f5f81a9058e696becb23ae14d1e284ec / 720
- **Area / components under test:** labartex (build test)
- **Machine:** user PC (Windows)

## What was tested and why

Build of deploy/Dockerfile.sandbox.lab-artex-debian12 at increment 4 as p2p-lab-artex:inc4.

## How it was run

Rootless Podman in the Hyper-V VM (4 CPU, 8 GB), CPU quota 2 cores. Unchanged stages may come from the layer cache.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 37.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5c604009f5f8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_194240Z_labartex_5c60400`
