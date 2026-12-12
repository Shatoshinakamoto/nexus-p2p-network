# 2026-12-12_120717Z_embodied-interop_48189ae — Rust nexus-embodb pack-verify accepts the Go commons' skills-only subset

- **Date (UTC) / duration:** 2026-12-12T12:07:17Z / 0.1 s
- **Requested by / task or thread:** thread Build embodied AI network in P2P-AI
- **Commit / branch / PR:** 48189ae7139a783291fc42badaa05377579d36c7 / not recorded
- **Area / components under test:** embodied-interop (integration test)
- **Machine:** cloud container

## What was tested and why

Cross-language check (plan rule ENW-R7): the gateway commons serves packs re-encoded by Go embodiedpack.Subset; the NEXUS Rust reader must still verify them. Input: the vector the Rust crate wrote and the Go-made skills-only subset of it.

## How it was run

nexus-embodb built from nexus-engine 08829a9d (cargo build -p nexus-embodb, debug); pack-verify --trust <vector publisher key> on both files.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo build -p nexus-embodb in nexus-engine; Go embodiedpack.Parse + Subset(skills) on the vector; nexus-embodb pack-verify --in subset.json --trust <key>

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/go-subset.json`: test project as it was given to the test
- `projects/input/pack-vector.json`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_120717Z_embodied-interop_48189ae`
