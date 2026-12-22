# 2026-12-22_041019Z_sast_1b2945e — SAST gate after NBS-18 and DHT G115 fix

- **Date (UTC) / duration:** 2026-12-22T04:10:19Z / 0.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1b2945ed6e75912b5abdc3da177c48532a5017b1 (plus uncommitted changes) / not recorded
- **Area / components under test:** sast (scan test)
- **Machine:** cloud container

## What was tested and why

gosec v2.30.0 (built with go1.27.5) on the three Go modules + Semgrep 1.184.0 p/default, compared with .sast-baseline.json

## How it was run

scripts/sast_gate.py check

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1b2945ed6e75` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/gosec-P2P-AI-Gateways.json`: result file
- `results/gosec-P2P-AI-Nodes.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_041019Z_sast_1b2945e`
