# 2026-12-12_194411Z_labartex_23cfb08 — ARTEX lab image build, increment 4 plus password file fix (candidate)

- **Date (UTC) / duration:** 2026-12-12T19:44:11Z / 33.3 s
- **Requested by / task or thread:** ADR-063 increment 4 PC validation
- **Commit / branch / PR:** 23cfb08bc13d64ffc67920edd9ed3443cfd5bea8 / 720
- **Area / components under test:** labartex (build test)
- **Machine:** user PC (Windows)

## What was tested and why

Candidate image p2p-lab-artex:inc4fix: increment 4 plus the fix that moves the password file out of pgdata.

## How it was run

Rootless Podman in the Hyper-V VM, CPU quota 2 cores, layer cache used.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 33.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `23cfb08bc13d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_194411Z_labartex_23cfb08`
