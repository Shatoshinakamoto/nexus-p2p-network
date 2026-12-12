# 2026-12-12_182310Z_labartex_c69b129 — ARTEX lab bring-up smoke, static mode, unmodified image (baseline)

- **Date (UTC) / duration:** 2026-12-12T18:23:10Z / 2.7 s
- **Requested by / task or thread:** ADR-063 increment 2 PC verification
- **Commit / branch / PR:** c69b129859f0f33c35b8cf2566c33d942e9e8142 / claude/artex-engine-179707757131193
- **Area / components under test:** labartex (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

p2plab entry of the image built at c69b1298: PostgreSQL, bridge, ARTEX start, report.

## How it was run

Lab container with the real seal (network none, read-only, cap-drop ALL, UID 10002). Smoke-only stand-in for the node broker in a second container, answered by local Ollama qwen2.5:3b.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 2.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `c69b129859f0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/main.go`: other evidence
- `artifacts/smoke.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_182310Z_labartex_c69b129`
