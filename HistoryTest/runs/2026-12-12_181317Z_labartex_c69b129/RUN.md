# 2026-12-12_181317Z_labartex_c69b129 — Build the ARTEX lab engine image (Podman, rootless)

- **Date (UTC) / duration:** 2026-12-12T18:13:17Z / 520.3 s
- **Requested by / task or thread:** ADR-063 increment 2 PC verification
- **Commit / branch / PR:** c69b129859f0f33c35b8cf2566c33d942e9e8142 / claude/artex-engine-179707757131193
- **Area / components under test:** labartex (build test)
- **Machine:** user PC (Windows)

## What was tested and why

Full build of deploy/Dockerfile.sandbox.lab-artex-debian12 from the repo root: ARTEX fork clone, Next.js static export, ARTEX server, our runner and driver, PostgreSQL runtime.

## How it was run

Rootless Podman on the PC's Hyper-V VM, 4 CPUs, 8 GB; no build args overridden.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 520.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c69b129859f0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_181317Z_labartex_c69b129`
