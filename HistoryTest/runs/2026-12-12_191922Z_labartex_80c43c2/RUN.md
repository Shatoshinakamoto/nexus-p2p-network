# 2026-12-12_191922Z_labartex_80c43c2 — ARTEX lab image build, increment 3 (mode A)

- **Date (UTC) / duration:** 2026-12-12T19:19:22Z / 42.0 s
- **Requested by / task or thread:** ADR-063 increment 3 PC validation
- **Commit / branch / PR:** 80c43c2a76b1ca9ce35ce2dd44a4e3f6ce668850 / 720
- **Area / components under test:** labartex (build test)
- **Machine:** user PC (Windows)

## What was tested and why

Build of deploy/Dockerfile.sandbox.lab-artex-debian12 at increment 3 as p2p-lab-artex:inc3.

## How it was run

Rootless Podman in the Hyper-V VM (4 CPU, 8 GB), CPU quota 2 cores. Unchanged stages may come from the layer cache of the increment 2 build.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 42.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `80c43c2a76b1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_191922Z_labartex_80c43c2`
