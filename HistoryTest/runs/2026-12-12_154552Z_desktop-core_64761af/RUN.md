# 2026-12-12_154552Z_desktop-core_64761af — Desktop core cargo test with the B4 usage and agents modules

- **Date (UTC) / duration:** 2026-12-12T15:45:52Z / 10.6 s
- **Requested by / task or thread:** tool-integrations thread, build batch B4
- **Commit / branch / PR:** 64761af9e97696c5ba2b51ecdd91f5659102d998 / PR 725 (claude/project-thread-iq0mie)
- **Area / components under test:** desktop-core (unit test)
- **Machine:** cloud container

## What was tested and why

The desktop core crate after adding usage.rs (Usage page parser) and agents.rs (Coding agents: config rendering, validators, owner-only key file, atomic writes, read-back, local gateway detection) and sharing key creation in keys.rs. Also builds the agents_config example used by the real-CLI e2e run.

## How it was run

cargo test in P2P-AI-Desktop/core on the cloud container (Linux). The Tauri shell is not built here (no WebKitGTK).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 10.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd P2P-AI-Desktop/core && cargo test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_154552Z_desktop-core_64761af`
