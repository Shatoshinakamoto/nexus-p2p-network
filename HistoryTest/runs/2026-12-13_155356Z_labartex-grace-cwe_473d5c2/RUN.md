# 2026-12-13_155356Z_labartex-grace-cwe_473d5c2 — ARTEX static idle grace 120s + CWE name->id fallback

- **Date (UTC) / duration:** 2026-12-13T15:53:56Z / 0.4 s
- **Requested by / task or thread:** offline-security-lab thread
- **Commit / branch / PR:** 473d5c24d01249b468d6d9d2557d076b8076d4af / 720
- **Area / components under test:** labartex-grace-cwe (unit test)
- **Machine:** cloud container

## What was tested and why

Cloud unit verification of two follow-ups from the confirming PC run: mode-aware default idle grace (static 120s so a finished review reaches complete inside the budget) and a conservative CWE vulnerability-class name->id fallback in the converter.

## How it was run

go test for the changed packages in the nodes Go module; cloud, no GPU. Confirming container e2e with gpt-oss:20b is the gate and runs on the PC.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (packages); exit code 0; duration 0.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `473d5c24d012` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_155356Z_labartex-grace-cwe_473d5c2`
