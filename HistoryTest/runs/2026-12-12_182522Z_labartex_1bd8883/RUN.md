# 2026-12-12_182522Z_labartex_1bd8883 — Rebuild the ARTEX lab image with the bring-up fixes (Podman, rootless, cached)

- **Date (UTC) / duration:** 2026-12-12T18:25:22Z / 71.4 s
- **Requested by / task or thread:** ADR-063 increment 2 PC verification
- **Commit / branch / PR:** 1bd88838c7805c096c18ed5bf1cd79a623cdf77c / claude/artex-engine-179707757131193
- **Area / components under test:** labartex (build test)
- **Machine:** user PC (Windows)

## What was tested and why

Not described.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 71.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1bd88838c780` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_182522Z_labartex_1bd8883`
